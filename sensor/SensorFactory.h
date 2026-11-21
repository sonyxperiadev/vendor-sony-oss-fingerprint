/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <memory>

#include "sensor/Sensor.h"

namespace sensor {

/**
 * Finds the fingerprint sensor of the device and initialises it.
 *
 * Returns nullptr if there is none (the HAL then reports no sensors). Throws
 * if a sensor is present but cannot be initialised.
 *
 * To support another vendor, add a Probe() function for it to the list in
 * SensorFactory.cpp. A probe returns nullptr if its hardware is not present.
 */
std::shared_ptr<Sensor> CreateSensor();

}  // namespace sensor
