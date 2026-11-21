/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <string_view>

#include "sensor/SensorFactory.h"

#define LOG_TAG FP_LOG_TAG("Sensor")
#include "util/Log.h"

namespace egistec {
/** The Egistec sensor, see egistec/Probe.cpp. */
std::shared_ptr<sensor::Sensor> Probe();
}  // namespace egistec

namespace sensor {

namespace {

/** A vendor: its name (for the log) and the function that finds its sensor. */
struct Backend {
    std::string_view name;
    std::shared_ptr<Sensor> (*probe)();
};

/** One entry per supported vendor, tried in order. */
const Backend kBackends[] = {
    {"Egistec", egistec::Probe},
};

}  // namespace

std::shared_ptr<Sensor> CreateSensor() {
    for (const Backend &backend : kBackends) {
        if (auto found = backend.probe()) {
            LOGI("Using the {} sensor", backend.name);
            return found;
        }
    }

    LOGW("No fingerprint sensor found");

    return nullptr;
}

}  // namespace sensor
