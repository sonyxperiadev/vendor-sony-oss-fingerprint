/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <memory>

#include "egistec/EgisFpDevice.h"
#include "egistec/bix/BixSensor.h"
#include "egistec/rbs/RbsSensor.h"

namespace egistec {

/**
 * Egistec sensor: present if /dev/esfp0 exists. The kernel driver tells which protocol
 * the TZ app of the platform speaks, see EgisFpDevice::GetProtocol().
 */
std::shared_ptr<sensor::Sensor> Probe() {
    if (!EgisFpDevice::Exists())
        return nullptr;

    EgisFpDevice dev;  // throws if it cannot be opened

    switch (dev.GetProtocol()) {
        case Protocol::kRbs:
            return std::make_shared<rbs::RbsSensor>(std::move(dev));
        case Protocol::kBix:
            return std::make_shared<bix::BixSensor>(std::move(dev));
    }

    return nullptr;
}

}  // namespace egistec
