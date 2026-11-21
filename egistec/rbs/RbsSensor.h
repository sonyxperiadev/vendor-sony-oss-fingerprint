/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <format>
#include <mutex>
#include <string>
#include <vector>

#include <hardware/hw_auth_token.h>

#include "egistec/EgisFpDevice.h"
#include "egistec/rbs/RbsTrustlet.h"
#include "qsee/KeymasterTrustlet.h"
#include "sensor/Sensor.h"

namespace egistec {

/**
 * Egis sensor behind the "RBS" protocol: a flat command per step.
 */
namespace rbs {

using sensor::CancelToken;
using sensor::Outcome;
using sensor::Sensor;
using sensor::SensorListener;

class RbsSensor : public Sensor {
   public:
    /** Powers the sensor and initialises it and the TZ app. Throws on failure. */
    explicit RbsSensor(EgisFpDevice &&dev);

    /** Shuts the TZ app down and powers the sensor off. */
    ~RbsSensor() override;

    /** "Egistec <hardware id>", e.g. "Egistec 0617". */
    std::string GetHardwareVersion() const override {
        return std::format("Egistec {:04x}", mHwId);
    }

    Outcome Enroll(int32_t userId, const hw_auth_token_t &hat, SensorListener &listener,
                   CancelToken &token) override;

    Outcome Authenticate(int32_t userId, uint64_t operationId, SensorListener &listener,
                         CancelToken &token) override;

    int Enumerate(int32_t userId, std::vector<uint32_t> &fids) override;

    int Remove(int32_t userId, uint32_t fid) override;

    uint64_t GetAuthenticatorId(int32_t userId) override;

   private:
    // The following need mMutex to be held.

    /**
     * Tells the TZ app which user's templates to use (data path). The TZ app wants the user id with
     * the path, unlike the BIX one.
     */
    int SelectUser(int32_t userId, const std::string &dataDir);

    /** Puts the sensor to sleep between operations (errors are only logged). */
    void Sleep();

    std::mutex mMutex;
    RbsTrustlet mTrustlet;
    EgisFpDevice mDev;
    qsee::MasterKey mMasterKey;  // from keymaster, for the templates
    uint32_t mHwId = 0;
    std::string mActiveDir;  // the directory the TZ app was last configured with
};

}  // namespace rbs

}  // namespace egistec
