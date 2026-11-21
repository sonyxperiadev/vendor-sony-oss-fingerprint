/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <cstdlib>
#include <exception>
#include <memory>
#include <string>

#include <android/binder_manager.h>
#include <android/binder_process.h>

#include "aidl/Fingerprint.h"
#include "sensor/SensorFactory.h"

#define LOG_TAG FP_LOG_TAG("Service")
#include "util/Log.h"

using aidl::android::hardware::biometrics::fingerprint::Fingerprint;

int main() {
    LOGI("Started");

    ABinderProcess_setThreadPoolMaxThreadCount(0);

    // Without a sensor (e.g. no /dev/esfp0) the HAL is still registered, with no sensors.
    std::shared_ptr<sensor::Sensor> device;
    try {
        device = sensor::CreateSensor();
    } catch (const std::exception &e) {
        LOGE("Failed to initialise the fingerprint sensor: {}", e.what());
        return EXIT_FAILURE;
    }

    std::shared_ptr<Fingerprint> hal = ndk::SharedRefBase::make<Fingerprint>(device);

    const std::string instance = std::string(Fingerprint::descriptor) + "/default";
    const binder_status_t status =
        AServiceManager_addService(hal->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        LOGE("Failed to register {}, status {}", instance, status);
        return EXIT_FAILURE;
    }

    LOGI("{} registered", instance);

    ABinderProcess_joinThreadPool();

    return EXIT_FAILURE;  // should never reach
}
