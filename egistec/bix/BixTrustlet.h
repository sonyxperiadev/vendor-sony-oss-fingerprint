/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "egistec/bix/BixFrame.h"
#include "egistec/bix/BixProtocol.h"
#include "qsee/DmaBuffer.h"
#include "qsee/MinkApp.h"
#include "qsee/Trustlet.h"
#include "util/Bytes.h"

namespace egistec::bix {

/**
 * The BIX TZ app: one TLV command per call, see BixFrame.h for the layout.
 *
 * The app is called through QSEECom (libQSEEComAPI.so) or, on the platforms where that
 * is only a compatibility layer over smcinvoke, through Mink objects; see
 * qsee::kTzTransport in qsee/TzApp.h and LoadAuto().
 */
class BixTrustlet {
   public:
    /**
     * Loads the TZ app (qsee::kTzFirmware) through the transport of qsee::kTzTransport. Throws if
     * that fails.
     */
    BixTrustlet();

    /** Unloads the TZ app. */
    ~BixTrustlet();

    /** What a command returned. */
    struct Result {
        int rc           = 0;      // transport status (QSEECom or Mink)
        uint32_t ec      = 0;      // status of the TZ app, 0 = ok
        uint32_t out_len = 0;      // size of the result in the dma-buf
        std::vector<uint8_t> out;  // the result, at most out_len bytes

        /** Neither the transport nor the TZ app reported an error. */
        bool IsOk() const {
            return rc == 0 && ec == 0;
        }
    };

    /** Unloads the TZ app and starts it again: it is in the state of a fresh start afterwards. */
    void Restart();

    /** True if the app is called through Mink (see kTzTransport in qsee/TzApp.h). */
    bool UsesMink() const {
        return mMink != nullptr;
    }

    /** A command with the payload in the message itself. */
    Result Command(CommandId command, util::Bytes payload = {});

    /**
     * A command that returns its result in a dma-buf. 'dmaIn' is written to the start of the
     * dma-buf before the call (the stages and the service reply read their input from there).
     */
    Result Query(CommandId command, util::Bytes payload, uint32_t outLen, util::Bytes dmaIn = {});

    /**
     * Reads 'property' (CommandId::kGetProperty); its value of up to 'outLen' bytes is in 'out'.
     */
    Result ReadProperty(Property property, uint32_t outLen);

    /** Writes 'value' to 'property' (CommandId::kSetProperty). */
    Result WriteProperty(Property property, util::Bytes value);

   private:
    class QseeApp;

    /** Loads the TZ app through the transport of qsee::kTzTransport. Throws if that fails. */
    void Load();

    /** Loads the TZ app through Mink. Throws if that fails. */
    void LoadMink();

    /** Loads the TZ app through QSEECom. Throws if that fails. */
    void LoadQsee();

    /**
     * tz_transport "auto": Mink if the TZ app answers through it, else QSEECom. Throws if QSEECom
     * cannot be loaded either.
     */
    void LoadAuto();

    /** Sends CommandId::kProbe: whether the TZ app answers through the loaded transport. */
    bool Answers();

    /** Unloads the TZ app; the next one starts with a fresh sequence number. */
    void Unload();

    /**
     * Command() and Query(): builds the request (the next sequence number, field28) and sends it
     * through the transport that was loaded.
     */
    Result Transact(CommandId command, util::Bytes payload, uint32_t outLen, bool useDmaBuf,
                    util::Bytes dmaIn);

    /** QSEECom: the whole request in the shared buffer, the result in a dma-buf. */
    Result TransactQsee(CommandId command, util::Bytes payload, uint32_t outLen, bool useDmaBuf,
                        util::Bytes dmaIn);

    /** Mink: only the message part of the request; the result comes back in chunks. */
    Result TransactMink(CommandId command, util::Bytes payload, uint32_t outLen, util::Bytes dmaIn);

    /** Exactly one of them is set. */
    std::unique_ptr<QseeApp> mQsee;
    std::unique_ptr<qsee::MinkApp> mMink;

    BufferAllocator mAllocator;
    uint32_t mSequence = 0;

    /**
     * A word of the request that is set after the first dma-buf command and never cleared again.
     */
    uint32_t mField28 = 0;
};

}  // namespace egistec::bix
