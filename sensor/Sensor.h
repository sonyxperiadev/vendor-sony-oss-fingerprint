/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <errno.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <hardware/hw_auth_token.h>

#include "sensor/CancelToken.h"

namespace sensor {

/** What getSensorProps reports; a sensor refuses to enroll more (Outcome::kNoSpace). */
inline constexpr int32_t kMaxEnrollmentsPerUser = 5;

/** Quality of a finger image, reported while an operation runs (AcquiredInfo of the AIDL). */
enum class Acquired {
    kGood,
    kPartial,
    kInsufficient,
    kDirty,
    kTooFast,
};

/** How a long running operation (Sensor::Enroll(), Sensor::Authenticate()) ended. */
enum class Outcome {
    kDone,      // finished, the result was reported through the listener
    kCanceled,  // the CancelToken was triggered
    kTimeout,
    kNoSpace,  // enroll: no free slot for another fingerprint
    kFailed,   // the TZ app or the sensor reported an error
};

/**
 * Receives events while an operation runs. Called from the thread that runs the
 * operation.
 */
class SensorListener {
   public:
    virtual ~SensorListener() = default;

    /** A finger image was taken; 'info' tells how good it was. */
    virtual void OnAcquired(Acquired info) = 0;

    /**
     * Progress of the enrollment of 'fid': 'remaining' more touches, 0 once it is complete and
     * saved.
     */
    virtual void OnEnrollProgress(uint32_t fid, uint32_t remaining) = 0;

    /** A finger was scanned but did not match. Authentication keeps running. */
    virtual void OnAuthRejected() = 0;

    /** The finger matched 'fid'; 'hat' is the token the TZ app signed. Ends the authentication. */
    virtual void OnAuthAccepted(uint32_t fid, const hw_auth_token_t &hat) = 0;
};

/**
 * One fingerprint sensor, whatever vendor or protocol is behind it (see egistec/).
 * The HAL (aidl/) only knows this interface.
 *
 * All operations are serialised by the implementation. Only Enroll() and
 * Authenticate() are long running; they stop when their CancelToken is triggered.
 */
class Sensor {
   public:
    virtual ~Sensor() = default;

    /**
     * What the framework shows as the hardware version of the sensor, e.g. "Egistec 0617".
     * The vendor and the identification of the chip are up to the backend.
     */
    virtual std::string GetHardwareVersion() const = 0;

    /**
     * Enrolls a new fingerprint for 'userId'. 'hat' is the auth token the framework got for the
     * enrollment (its challenge comes from GenerateChallenge()). Progress and the id of the new
     * fingerprint are reported through 'listener'. Runs until the enrollment is complete, fails or
     * 'token' is triggered.
     */
    virtual Outcome Enroll(int32_t userId, const hw_auth_token_t &hat, SensorListener &listener,
                           CancelToken &token) = 0;

    /**
     * Waits for a finger and matches it against the fingerprints of 'userId', until one matches,
     * something fails or 'token' is triggered. 'operationId' goes into the auth token the TZ app
     * signs on a match (0: no token is wanted).
     */
    virtual Outcome Authenticate(int32_t userId, uint64_t operationId, SensorListener &listener,
                                 CancelToken &token) = 0;

    /** The ids of the fingerprints enrolled for 'userId'. 0 or a negative error. */
    virtual int Enumerate(int32_t userId, std::vector<uint32_t> &fids) = 0;

    /** Removes the fingerprint 'fid' of 'userId'. 0 or a negative error. */
    virtual int Remove(int32_t userId, uint32_t fid) = 0;

    /**
     * The authenticator id of the fingerprints of 'userId' (it changes with every new enrollment);
     * 0 if there are none or it cannot be read.
     */
    virtual uint64_t GetAuthenticatorId(int32_t userId) = 0;

    /**
     * Sensors whose TZ app hands out the challenge of the enroll HAT itself (Egistec BIX) return
     * it here.
     * -ENOSYS: the sensor does not care, the HAL makes one up.
     */
    virtual int GenerateChallenge(int64_t &challenge) {
        (void)challenge;

        return -ENOSYS;
    }
};

}  // namespace sensor
