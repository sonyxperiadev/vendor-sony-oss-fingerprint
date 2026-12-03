/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <memory>
#include <mutex>
#include <vector>

#include <aidl/android/hardware/biometrics/fingerprint/BnFingerprint.h>

#include "aidl/LockoutTracker.h"
#include "aidl/Session.h"
#include "sensor/Sensor.h"

namespace aidl::android::hardware::biometrics::fingerprint {

/**
 * IFingerprint for the one fingerprint sensor of the device (see sensor::CreateSensor()).
 */
class Fingerprint : public BnFingerprint {
   public:
    static constexpr int32_t kSensorId = 0;

    /** 'sensor' may be null: the HAL is then registered but reports no sensors. */
    explicit Fingerprint(std::shared_ptr<sensor::Sensor> sensor);

    /** Describes the sensor, or none if there is no sensor. */
    ndk::ScopedAStatus getSensorProps(std::vector<SensorProps> *out) override;

    /** Starts a session of 'userId'; a session that is still open is closed first. */
    ndk::ScopedAStatus createSession(int32_t sensorId, int32_t userId,
                                     const std::shared_ptr<ISessionCallback> &cb,
                                     std::shared_ptr<ISession> *out) override;

   private:
    const std::shared_ptr<sensor::Sensor> mSensor;
    /** Shared by all sessions: the failed attempts do not start from zero in a new session. */
    const std::shared_ptr<LockoutTracker> mLockout = std::make_shared<LockoutTracker>();

    std::mutex mMutex;
    std::weak_ptr<Session> mSession;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint
