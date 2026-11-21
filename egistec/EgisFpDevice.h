/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2020 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <string_view>

#include "sensor/CancelToken.h"

namespace egistec {

/**
 * Protocol of the TZ app of the platform. The values are the answer of kernel::kGetProtocol (in
 * int_mode, EGIS_PROTOCOL_* of etxxx_fp.h): the devicetree of the platform sets
 * "egistec,rbs-platform" for RBS, otherwise the sensor speaks BIX.
 */
enum class Protocol : uint32_t {
    kBix = 0,
    kRbs = 1,
};

/** What EgisFpDevice::WaitForFinger() ended with. */
enum class Wake {
    kFinger,
    kCanceled,  // the CancelToken was triggered
    kTimeout,
    kError,
};

/**
 * Kernel driver "etxxx_fp" (/dev/esfp0). Opcodes are raw numbers (not _IO*() encoded) and must be
 * kept in sync with etxxx_fp.h in the kernel.
 */
namespace kernel {

/**
 * The ioctls of the driver. kGetResource claims the GPIOs, regulators and pinctrl; until it
 * succeeded the driver refuses every ioctl but kGetResource and kGetProtocol with -EACCES.
 */
enum Ioctl : unsigned {
    kSensorReset     = 0x04,
    kPowerOnOff      = 0x05,
    kResetSet        = 0x07,
    kGetResource     = 0x11,
    kIntTriggerInit  = 0xa4,
    kIntTriggerClose = 0xa5,
    kIntTriggerAbort = 0xa8,
    kGetProtocol     = 0xff,
};

/** Trigger modes of kIntTriggerInit. */
enum IntMode : int {
    kEdgeFalling = 0,
    kEdgeRising  = 1,
    kLevelLow    = 2,
    kLevelHigh   = 3,
};

/** The protocol of a kernel driver that predates kGetProtocol. */
inline constexpr Protocol kDefaultProtocol = Protocol::kBix;

/** detect_period of kIntTriggerInit; 0 for the level modes. */
inline constexpr uint32_t kDetectPeriod = 0;

/** detect_threshold of kIntTriggerInit; 0 for the level modes. */
inline constexpr uint32_t kDetectThreshold = 0;

}  // namespace kernel

/** The device node of the kernel driver: power, reset and the interrupt of the sensor. */
class EgisFpDevice {
   public:
    /** Whether the device node exists, i.e. the platform has this sensor. */
    static bool Exists();

    /** Opens the device. Throws if that fails. */
    EgisFpDevice();

    ~EgisFpDevice();

    EgisFpDevice(EgisFpDevice &&other) noexcept;
    EgisFpDevice &operator=(EgisFpDevice &&other) noexcept;

    // The methods below return 0 or -1 with errno set, like ioctl(), and log their failures.

    /**
     * Pulse the reset line (low -> high).
     */
    int Reset() const;

    /**
     * Power the sensor and release it from reset. The driver leaves the
     * sensor held in reset after probe, and the TZ app cannot talk to it over
     * SPI until it is released.
     */
    int Enable() const;

    /**
     * Hold the sensor in reset and remove power.
     */
    int Disable() const;

    /**
     * Recovery for a sensor communication error reported by the TZ app: Disable(), then Enable()
     * (power off, power on, reset).
     */
    int PowerCycle() const;

    /**
     * The two halves of Enable()/Disable() for protocols that talk to the TZ app in
     * between: PowerOn() only switches the rail on (no reset), PowerOff() holds the
     * sensor in reset and removes power.
     */
    int PowerOn() const;
    int PowerOff() const;

    /**
     * Arm the sensor interrupt right before waiting for it (close, init, wait, close). The driver
     * keeps poll() readable ("finger on") until it is re-armed, so a stale event of the previous
     * wait is dropped.
     */
    int ArmInterrupt() const;

    /** ArmInterrupt() with the trigger mode 'mode' (kernel::IntMode). */
    int ArmInterrupt(int mode) const;

    /** Disables the interrupt again. */
    int DisarmInterrupt() const;

    /**
     * Arms the interrupt, waits for the finger (or the token, or 'timeoutMs', -1: none) and
     * disarms it again.
     */
    Wake WaitForFinger(const sensor::CancelToken &token, int timeoutMs = -1) const;

    /** The fd of the device node. */
    int GetFd() const {
        return mFd;
    }

    /** The protocol of the TZ app of this platform, as told by the kernel driver. */
    Protocol GetProtocol() const {
        return mProtocol;
    }

   private:
    static constexpr std::string_view kDevicePath = "/dev/esfp0";

    /** Drives the reset line ('high' releases the sensor from reset). */
    int SetReset(bool high) const;

    /** Switches the power rail of the sensor. */
    int SetPower(bool on) const;

    int mFd = -1;

    /**
     * True between a successful Enable() and the next Disable(); Enable() only pulses the reset
     * line on an off -> on transition.
     */
    mutable bool mPowered = false;
    Protocol mProtocol    = kernel::kDefaultProtocol;
};

}  // namespace egistec
