/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <unordered_set>

#include <aidl/android/hardware/biometrics/common/BnCancellationSignal.h>
#include <aidl/android/hardware/biometrics/fingerprint/BnSession.h>
#include <aidl/android/hardware/biometrics/fingerprint/ISessionCallback.h>

#include "aidl/LockoutTracker.h"
#include "aidl/WorkerThread.h"
#include "sensor/Sensor.h"

namespace aidl::android::hardware::biometrics::fingerprint {

/**
 * One session of the framework with the sensor. Every request is executed on the
 * session's worker thread; enroll and authenticate keep running there until they
 * finish or their cancellation signal is triggered.
 */
class Session : public BnSession, public sensor::SensorListener {
   public:
    Session(int32_t userId, std::shared_ptr<ISessionCallback> cb,
            std::shared_ptr<sensor::Sensor> sensor, std::shared_ptr<LockoutTracker> lockout);

    ~Session() override;

    bool IsClosed() const {
        return mClosed.load();
    }

    // ISession

    ndk::ScopedAStatus generateChallenge() override;

    ndk::ScopedAStatus revokeChallenge(int64_t challenge) override;

    ndk::ScopedAStatus enroll(const keymaster::HardwareAuthToken &hat,
                              std::shared_ptr<common::ICancellationSignal> *out) override;

    ndk::ScopedAStatus authenticate(int64_t operationId,
                                    std::shared_ptr<common::ICancellationSignal> *out) override;

    ndk::ScopedAStatus detectInteraction(
        std::shared_ptr<common::ICancellationSignal> *out) override;

    ndk::ScopedAStatus enumerateEnrollments() override;

    ndk::ScopedAStatus removeEnrollments(const std::vector<int32_t> &enrollmentIds) override;

    ndk::ScopedAStatus getAuthenticatorId() override;

    ndk::ScopedAStatus invalidateAuthenticatorId() override;

    ndk::ScopedAStatus resetLockout(const keymaster::HardwareAuthToken &hat) override;

    ndk::ScopedAStatus close() override;

    // The sensor is not under the display, so the UI related calls do nothing.

    ndk::ScopedAStatus onPointerDown(int32_t pointerId, int32_t x, int32_t y, float minor,
                                     float major) override;

    ndk::ScopedAStatus onPointerUp(int32_t pointerId) override;

    ndk::ScopedAStatus onUiReady() override;

    // Added in later versions of the interface.

    ndk::ScopedAStatus authenticateWithContext(int64_t operationId,
                                               const common::OperationContext &context,
                                               std::shared_ptr<common::ICancellationSignal> *out);

    ndk::ScopedAStatus enrollWithContext(const keymaster::HardwareAuthToken &hat,
                                         const common::OperationContext &context,
                                         std::shared_ptr<common::ICancellationSignal> *out);

    ndk::ScopedAStatus detectInteractionWithContext(
        const common::OperationContext &context, std::shared_ptr<common::ICancellationSignal> *out);

    ndk::ScopedAStatus onPointerDownWithContext(const PointerContext &context);

    ndk::ScopedAStatus onPointerUpWithContext(const PointerContext &context);

    ndk::ScopedAStatus onContextChanged(const common::OperationContext &context);

    ndk::ScopedAStatus onPointerCancelWithContext(const PointerContext &context);

    ndk::ScopedAStatus setIgnoreDisplayTouches(bool shouldIgnore);

   private:
    // sensor::SensorListener

    void OnAcquired(sensor::Acquired info) override;

    void OnEnrollProgress(uint32_t fid, uint32_t remaining) override;

    void OnAuthRejected() override;

    void OnAuthAccepted(uint32_t fid, const hw_auth_token_t &hat) override;

    /** Posts a request to the worker thread; fails once the session is closed. */
    ndk::ScopedAStatus Post(std::function<void()> task);

    /** Posts a long running operation and hands out its cancellation signal. */
    ndk::ScopedAStatus PostCancelable(std::function<void(sensor::CancelToken &)> op,
                                      std::shared_ptr<common::ICancellationSignal> *out);

    /** Triggers the cancellation of the operation that runs right now, if any. */
    void CancelActive();

    /**
     * The bodies of enroll(), authenticate() and detectInteraction(), run on the worker thread.
     * Each reports the end of its operation through mCb.
     */
    void RunEnroll(const keymaster::HardwareAuthToken &hat, sensor::CancelToken &token);

    void RunAuthenticate(int64_t operationId, sensor::CancelToken &token);

    void RunDetect(sensor::CancelToken &token);

    /** Reports how an operation ended (onError() unless it was a success the listener reported). */
    void ReportOutcome(sensor::Outcome outcome);

    /** Tells the framework about a lockout; a timed one is cleared by a timer when it is over. */
    void ReportLockout(const LockoutStatus &status);

    const int32_t mUserId;
    const std::shared_ptr<ISessionCallback> mCb;
    const std::shared_ptr<sensor::Sensor> mSensor;
    const std::shared_ptr<LockoutTracker> mLockout;

    std::atomic<bool> mClosed{false};

    std::mutex mActiveMutex;
    std::shared_ptr<sensor::CancelToken> mActive;

    /** Set when a failed attempt locked the user out during authenticate(); worker thread only. */
    bool mLockedOut = false;

    std::unordered_set<int64_t> mChallenges;

    WorkerThread mWorker;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint
