/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <format>

#include <android/binder_status.h>

#include "aidl/Fingerprint.h"

#define LOG_TAG FP_LOG_TAG("HAL")
#include "util/Log.h"

namespace aidl::android::hardware::biometrics::fingerprint {

Fingerprint::Fingerprint(std::shared_ptr<sensor::Sensor> sensor) : mSensor(std::move(sensor)) {
}

ndk::ScopedAStatus Fingerprint::getSensorProps(std::vector<SensorProps> *out) {
    // No sensor on this device: report none.
    if (!mSensor)
        return ndk::ScopedAStatus::ok();

    common::ComponentInfo sensor;
    sensor.componentId     = "fingerprintSensor";
    sensor.hardwareVersion = mSensor->GetHardwareVersion();
    sensor.firmwareVersion = "";
    sensor.serialNumber    = "";
    sensor.softwareVersion = "";

    common::CommonProps commonProps;
    commonProps.sensorId              = kSensorId;
    commonProps.sensorStrength        = common::SensorStrength::STRONG;
    commonProps.maxEnrollmentsPerUser = ::sensor::kMaxEnrollmentsPerUser;
    commonProps.componentInfo         = {sensor};

    SensorProps props;
    props.commonProps                = commonProps;
    props.sensorType                 = FingerprintSensorType::REAR;
    props.sensorLocations            = {SensorLocation()};
    props.supportsNavigationGestures = false;
    props.supportsDetectInteraction  = true;
    props.halHandlesDisplayTouches   = false;
    props.halControlsIllumination    = false;

    out->push_back(std::move(props));

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Fingerprint::createSession(int32_t sensorId, int32_t userId,
                                              const std::shared_ptr<ISessionCallback> &cb,
                                              std::shared_ptr<ISession> *out) {
    if (!mSensor) {
        LOGE("createSession: there is no sensor");
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }

    if (sensorId != kSensorId || userId < 0 || cb == nullptr) {
        LOGE("createSession: invalid arguments (sensor {}, user {})", sensorId, userId);
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }

    std::lock_guard lock(mMutex);

    /*
     * The framework closes a session before it creates the next one. If that did not happen (e.g.
     * it was restarted), stop the old session now.
     */
    if (auto previous = mSession.lock()) {
        if (!previous->IsClosed()) {
            LOGW("createSession: closing the previous session");
            previous->close();
        }
    }

    auto session = ndk::SharedRefBase::make<Session>(userId, cb, mSensor, mLockout);
    mSession     = session;
    *out         = session;

    return ndk::ScopedAStatus::ok();
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
