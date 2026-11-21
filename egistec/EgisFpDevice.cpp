/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <string_view>
#include <utility>

#include "egistec/EgisFpDevice.h"

#define LOG_TAG FP_LOG_TAG("Egis")
#include "util/Log.h"

namespace egistec {

namespace kernel {

/**
 * Mirrors struct egisfp_ioctl_cmd_t (etxxx_fp.h). The driver always copies sizeof()
 * of it from userspace, so the full 16 bytes must be passed.
 */
struct IoctlCmd {
    uint32_t int_mode;
    uint32_t detect_period;
    uint32_t detect_threshold;
    uint32_t power_on;
};
static_assert(sizeof(IoctlCmd) == 16, "has to match egisfp_ioctl_cmd_t of the driver");

}  // namespace kernel

namespace {

/** For the log. */
std::string_view ProtocolName(Protocol protocol) {
    return protocol == Protocol::kRbs ? "RBS" : "BIX";
}

}  // namespace

bool EgisFpDevice::Exists() {
    return access(kDevicePath.data(), F_OK) == 0;
}

EgisFpDevice::EgisFpDevice() {
    mFd = open(kDevicePath.data(), O_RDWR);

    if (mFd < 0)
        util::ThrowError("Failed to open fingerprint device! fd={}, strerror={}", mFd,
                         strerror(errno));

    /*
     * Which protocol does the TZ app of this platform speak? The driver answers
     * this one before FP_GET_RESOURCE as well.
     */
    kernel::IoctlCmd query = {};
    query.int_mode         = 0xffffffff;
    if (ioctl(mFd, kernel::kGetProtocol, &query) == 0 &&
        (query.int_mode == static_cast<uint32_t>(Protocol::kRbs) ||
         query.int_mode == static_cast<uint32_t>(Protocol::kBix))) {
        mProtocol = static_cast<Protocol>(query.int_mode);
    } else {
        mProtocol = kernel::kDefaultProtocol;
        LOGW("The driver does not report the protocol, assuming {}", ProtocolName(mProtocol));
    }

    LOGI("Protocol: {}", ProtocolName(mProtocol));

    /*
     * Claim the platform resources (GPIOs, regulators, pinctrl): the driver refuses the power,
     * reset and interrupt ioctls with -EACCES until this was done, so without it there is no
     * sensor.
     */
    if (ioctl(mFd, kernel::kGetResource) < 0) {
        const int err = errno;
        close(mFd);
        mFd = -1;
        util::ThrowError("FP_GET_RESOURCE failed on {}: {} (check dmesg for [EGISFP])", kDevicePath,
                         strerror(err));
    }
}

EgisFpDevice::~EgisFpDevice() {
    if (mFd >= 0)
        close(mFd);
    mFd = -1;
}

EgisFpDevice::EgisFpDevice(EgisFpDevice &&other) noexcept
    : mFd(std::exchange(other.mFd, -1)), mPowered(other.mPowered), mProtocol(other.mProtocol) {
}

EgisFpDevice &EgisFpDevice::operator=(EgisFpDevice &&other) noexcept {
    std::swap(mFd, other.mFd);
    std::swap(mPowered, other.mPowered);
    std::swap(mProtocol, other.mProtocol);

    return *this;
}

int EgisFpDevice::SetReset(bool high) const {
    kernel::IoctlCmd cmd = {};
    cmd.int_mode         = high ? 1 : 0;
    int rc               = ioctl(mFd, kernel::kResetSet, &cmd);
    LOGE_IF(rc, "FP_RESET_SET({}) failed: {}", high, strerror(errno));

    return rc;
}

int EgisFpDevice::SetPower(bool on) const {
    kernel::IoctlCmd cmd = {};
    /*
     * The driver reads the power mode from power_on: 1 is on, 0 is off. (2 would select
     * the higher voltage of the external ldo; no platform has needed it so far.)
     */
    cmd.power_on = on ? 1 : 0;
    int rc       = ioctl(mFd, kernel::kPowerOnOff, &cmd);
    LOGE_IF(rc, "FP_POWER_ONOFF({}) failed: {}", on, strerror(errno));

    return rc;
}

int EgisFpDevice::Reset() const {
    int rc = ioctl(mFd, kernel::kSensorReset);
    LOGE_IF(rc, "FP_SENSOR_RESET failed: {}", strerror(errno));

    return rc;
}

int EgisFpDevice::Enable() const {
    int rc = SetPower(true);
    if (rc)
        return rc;

    if (!mPowered) {
        // Only after the rail was off: release the sensor from reset before the first SPI access.
        rc = Reset();
        if (rc)
            return rc;

        mPowered = true;
    }

    return 0;
}

int EgisFpDevice::PowerOn() const {
    return SetPower(true);
}

int EgisFpDevice::PowerOff() const {
    SetReset(false);
    int rc   = SetPower(false);
    mPowered = false;

    return rc;
}

int EgisFpDevice::Disable() const {
    return PowerOff();
}

int EgisFpDevice::PowerCycle() const {
    LOGW("Sensor communication error, power cycling the sensor");
    Disable();

    return Enable();
}

int EgisFpDevice::ArmInterrupt() const {
    // Level low for RBS, level high for BIX.
    return ArmInterrupt(mProtocol == Protocol::kRbs ? kernel::kLevelLow : kernel::kLevelHigh);
}

int EgisFpDevice::ArmInterrupt(int mode) const {
    kernel::IoctlCmd cmd = {};

    ioctl(mFd, kernel::kIntTriggerClose);

    cmd.int_mode         = mode;
    cmd.detect_period    = kernel::kDetectPeriod;
    cmd.detect_threshold = kernel::kDetectThreshold;

    int rc = ioctl(mFd, kernel::kIntTriggerInit, &cmd);
    LOGE_IF(rc, "INT_TRIGGER_INIT failed: {}", strerror(errno));

    return rc;
}

int EgisFpDevice::DisarmInterrupt() const {
    return ioctl(mFd, kernel::kIntTriggerClose);
}

Wake EgisFpDevice::WaitForFinger(const sensor::CancelToken &token, int timeoutMs) const {
    using Result = sensor::CancelToken::Result;

    if (token.IsCanceled())
        return Wake::kCanceled;

    // The driver makes the device readable while the finger is on the sensor.
    ArmInterrupt();
    const Result result = token.Wait(mFd, timeoutMs);
    DisarmInterrupt();

    switch (result) {
        case Result::kReady:
            return Wake::kFinger;
        case Result::kCanceled:
            return Wake::kCanceled;
        case Result::kTimeout:
            return Wake::kTimeout;
        case Result::kError:
            break;
    }

    return Wake::kError;
}

}  // namespace egistec
