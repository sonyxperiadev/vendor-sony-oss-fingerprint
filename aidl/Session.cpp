/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <algorithm>
#include <chrono>
#include <random>
#include <thread>

#include <android/binder_status.h>

#include "aidl/Hat.h"
#include "aidl/Session.h"

#define LOG_TAG FP_LOG_TAG("Session")
#include "util/Log.h"

namespace aidl::android::hardware::biometrics::fingerprint {

namespace {

/**
 * A short delay after a rejected finger to prevent unintended consecutive failure detections
 * caused by rapid successive attempts.
 */
constexpr int kRejectDelayMs = 300;

constexpr size_t kMaxChallenges = 16;

/** The ICancellationSignal handed out for a long running operation: triggers its CancelToken. */
class CancellationSignal : public common::BnCancellationSignal {
   public:
    explicit CancellationSignal(std::shared_ptr<sensor::CancelToken> token)
        : mToken(std::move(token)) {
    }

    ndk::ScopedAStatus cancel() override {
        mToken->Cancel();

        return ndk::ScopedAStatus::ok();
    }

   private:
    std::shared_ptr<sensor::CancelToken> mToken;
};

/** sensor::Acquired -> AcquiredInfo of the AIDL. */
AcquiredInfo ToAcquiredInfo(sensor::Acquired info) {
    switch (info) {
        case sensor::Acquired::kGood:
            return AcquiredInfo::GOOD;
        case sensor::Acquired::kPartial:
            return AcquiredInfo::PARTIAL;
        case sensor::Acquired::kInsufficient:
            return AcquiredInfo::INSUFFICIENT;
        case sensor::Acquired::kDirty:
            return AcquiredInfo::SENSOR_DIRTY;
        case sensor::Acquired::kTooFast:
            return AcquiredInfo::TOO_FAST;
    }

    return AcquiredInfo::UNKNOWN;
}

/** A random, non-zero challenge, for sensors that do not hand out their own. */
int64_t RandomChallenge() {
    std::random_device rd;
    for (;;) {
        const uint64_t value = (static_cast<uint64_t>(rd()) << 32) | rd();
        if (value != 0)
            return static_cast<int64_t>(value);
    }
}

}  // namespace

Session::Session(int32_t userId, std::shared_ptr<ISessionCallback> cb,
                 std::shared_ptr<sensor::Sensor> sensor, std::shared_ptr<LockoutTracker> lockout)
    : mUserId(userId),
      mCb(std::move(cb)),
      mSensor(std::move(sensor)),
      mLockout(std::move(lockout)) {
    LOGI("Session created for user {}", mUserId);
}

Session::~Session() {
    // Wake up a running operation, then wait for the worker to finish.
    CancelActive();
    mWorker.Stop();
}

ndk::ScopedAStatus Session::Post(std::function<void()> task) {
    if (mClosed.load())
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);

    mWorker.Post(std::move(task));

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::PostCancelable(std::function<void(sensor::CancelToken &)> op,
                                           std::shared_ptr<common::ICancellationSignal> *out) {
    if (mClosed.load())
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);

    auto token = std::make_shared<sensor::CancelToken>();
    {
        std::lock_guard lock(mActiveMutex);
        mActive = token;
    }

    *out = ndk::SharedRefBase::make<CancellationSignal>(token);

    mWorker.Post([this, token, op = std::move(op)] {
        op(*token);

        std::lock_guard lock(mActiveMutex);
        if (mActive == token)
            mActive.reset();
    });

    return ndk::ScopedAStatus::ok();
}

void Session::CancelActive() {
    std::lock_guard lock(mActiveMutex);
    if (mActive)
        mActive->Cancel();
}

// Challenges

ndk::ScopedAStatus Session::generateChallenge() {
    return Post([this] {
        if (mChallenges.size() >= kMaxChallenges)
            mChallenges.erase(mChallenges.begin());

        // The TZ app of some sensors checks the challenge of the auth token itself.
        int64_t challenge = 0;
        if (!mSensor || mSensor->GenerateChallenge(challenge))
            challenge = RandomChallenge();
        mChallenges.insert(challenge);
        mCb->onChallengeGenerated(challenge);
    });
}

ndk::ScopedAStatus Session::revokeChallenge(int64_t challenge) {
    return Post([this, challenge] {
        mChallenges.erase(challenge);
        mCb->onChallengeRevoked(challenge);
    });
}

// Enroll

ndk::ScopedAStatus Session::enroll(const keymaster::HardwareAuthToken &hat,
                                   std::shared_ptr<common::ICancellationSignal> *out) {
    return PostCancelable([this, hat](sensor::CancelToken &token) { RunEnroll(hat, token); }, out);
}

void Session::RunEnroll(const keymaster::HardwareAuthToken &aidlHat, sensor::CancelToken &token) {
    if (token.IsCanceled()) {
        mCb->onError(Error::CANCELED, 0);
        return;
    }

    hw_auth_token_t hat;
    if (!ToHwAuthToken(aidlHat, hat)) {
        LOGE("Enroll: malformed auth token (mac of {} bytes)", aidlHat.mac.size());
        mCb->onError(Error::UNABLE_TO_PROCESS, 0);
        return;
    }

    if (mChallenges.count(aidlHat.challenge) == 0) {
        LOGE("Enroll: auth token has an unknown challenge");
        mCb->onError(Error::UNABLE_TO_PROCESS, 0);
        return;
    }

    LOGI("Starting enroll for user {}", mUserId);
    ReportOutcome(mSensor->Enroll(mUserId, hat, *this, token));
}

// Authenticate

ndk::ScopedAStatus Session::authenticate(int64_t operationId,
                                         std::shared_ptr<common::ICancellationSignal> *out) {
    return PostCancelable(
        [this, operationId](sensor::CancelToken &token) { RunAuthenticate(operationId, token); },
        out);
}

void Session::RunAuthenticate(int64_t operationId, sensor::CancelToken &token) {
    if (token.IsCanceled()) {
        mCb->onError(Error::CANCELED, 0);
        return;
    }

    /*
     * The framework does not ask while it knows about a lockout, but it may have lost that
     * knowledge (a new session, a restart of the framework).
     */
    const LockoutStatus lockout = mLockout->Check(mUserId);
    if (lockout.mode != LockoutMode::kNone) {
        LOGW("User {} is locked out, not authenticating", mUserId);
        ReportLockout(lockout);
        return;
    }

    LOGI("Starting authentication for user {}", mUserId);
    mLockedOut = false;
    const sensor::Outcome outcome =
        mSensor->Authenticate(mUserId, static_cast<uint64_t>(operationId), *this, token);
    // A lockout already ended the operation; the cancel it caused is not an error to report.
    if (!mLockedOut)
        ReportOutcome(outcome);
}

void Session::ReportLockout(const LockoutStatus &status) {
    switch (status.mode) {
        case LockoutMode::kNone:
            return;
        case LockoutMode::kPermanent:
            mCb->onLockoutPermanent();
            return;
        case LockoutMode::kTimed:
            mCb->onLockoutTimed(status.remainingMs);
            // The timer holds what it needs, the session may be gone when it fires.
            std::thread([cb = mCb, lockout = mLockout, user = mUserId,
                         generation = status.generation, ms = status.remainingMs] {
                std::this_thread::sleep_for(std::chrono::milliseconds(ms));
                if (lockout->TimerValid(user, generation) &&
                    lockout->Check(user).mode == LockoutMode::kNone)
                    cb->onLockoutCleared();
            }).detach();
            return;
    }
}

void Session::ReportOutcome(sensor::Outcome outcome) {
    switch (outcome) {
        case sensor::Outcome::kDone:
            // The result was already delivered through the listener.
            break;
        case sensor::Outcome::kCanceled:
            mCb->onError(Error::CANCELED, 0);
            break;
        case sensor::Outcome::kTimeout:
            mCb->onError(Error::TIMEOUT, 0);
            break;
        case sensor::Outcome::kNoSpace:
            mCb->onError(Error::NO_SPACE, 0);
            break;
        case sensor::Outcome::kFailed:
            mCb->onError(Error::UNABLE_TO_PROCESS, 0);
            break;
    }
}

// SensorListener

void Session::OnAcquired(sensor::Acquired info) {
    mCb->onAcquired(ToAcquiredInfo(info), 0);
}

void Session::OnEnrollProgress(uint32_t fid, uint32_t remaining) {
    mCb->onEnrollmentProgress(static_cast<int32_t>(fid), static_cast<int32_t>(remaining));
}

void Session::OnAuthRejected() {
    mCb->onAuthenticationFailed();

    std::shared_ptr<sensor::CancelToken> active;
    {
        std::lock_guard lock(mActiveMutex);
        active = mActive;
    }

    const LockoutStatus lockout = mLockout->Fail(mUserId);
    if (lockout.mode != LockoutMode::kNone) {
        LOGW("User {} is locked out after a failed attempt", mUserId);
        ReportLockout(lockout);
        // The lockout ends the authentication: stop the sensor from taking more attempts.
        mLockedOut = true;
        if (active)
            active->Cancel();
        return;
    }

    /*
     * This runs on the worker thread, so the wait also delays the next attempt of the sensor. A
     * cancellation of the operation ends it at once.
     */
    if (active)
        active->WaitCanceled(kRejectDelayMs);
}

void Session::OnAuthAccepted(uint32_t fid, const hw_auth_token_t &hat) {
    mLockout->Reset(mUserId);
    mCb->onAuthenticationSucceeded(static_cast<int32_t>(fid), ToAidlHat(hat));
}

// Enrollments

ndk::ScopedAStatus Session::enumerateEnrollments() {
    return Post([this] {
        std::vector<uint32_t> fids;
        if (mSensor->Enumerate(mUserId, fids)) {
            mCb->onError(Error::UNABLE_TO_PROCESS, 0);
            return;
        }

        mCb->onEnrollmentsEnumerated(std::vector<int32_t>(fids.begin(), fids.end()));
    });
}

ndk::ScopedAStatus Session::removeEnrollments(const std::vector<int32_t> &enrollmentIds) {
    return Post([this, ids = enrollmentIds] {
        for (const int32_t id : ids) {
            if (mSensor->Remove(mUserId, static_cast<uint32_t>(id))) {
                mCb->onError(Error::UNABLE_TO_REMOVE, 0);
                return;
            }
        }

        mCb->onEnrollmentsRemoved(ids);
    });
}

ndk::ScopedAStatus Session::getAuthenticatorId() {
    return Post([this] {
        mCb->onAuthenticatorIdRetrieved(static_cast<int64_t>(mSensor->GetAuthenticatorId(mUserId)));
    });
}

ndk::ScopedAStatus Session::invalidateAuthenticatorId() {
    return Post([this] {
        mCb->onAuthenticatorIdInvalidated(
            static_cast<int64_t>(mSensor->GetAuthenticatorId(mUserId)));
    });
}

ndk::ScopedAStatus Session::resetLockout(const keymaster::HardwareAuthToken & /*hat*/) {
    // Asked after a strong authentication of the user.
    return Post([this] {
        mLockout->Reset(mUserId);
        mCb->onLockoutCleared();
    });
}

ndk::ScopedAStatus Session::close() {
    if (mClosed.exchange(true))
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);

    LOGI("Session of user {} closed", mUserId);
    CancelActive();
    mWorker.Post([this] { mCb->onSessionClosed(); });

    return ndk::ScopedAStatus::ok();
}

// Detect interaction

/**
 * The framework asks for a detection when the user may not unlock with the finger yet (after a
 * boot, say): it only wants to know that a finger touched the sensor, not whose it is.
 * system_server does not survive an exception from this call, so it has to work.
 *
 * It is run as an authentication whose result is thrown away: the first finger that is processed,
 * matching or not, is reported as an interaction, and nothing about the match leaves the HAL.
 */
namespace {

class DetectListener : public sensor::SensorListener {
   public:
    DetectListener(const std::shared_ptr<ISessionCallback> &cb, sensor::CancelToken &token)
        : mCb(cb), mToken(token) {
    }

    bool HasDetected() const {
        return mDetected;
    }

    void OnAcquired(sensor::Acquired) override {
    }

    void OnEnrollProgress(uint32_t, uint32_t) override {
    }

    void OnAuthRejected() override {
        ReportDetection();
    }

    void OnAuthAccepted(uint32_t, const hw_auth_token_t &) override {
        ReportDetection();
    }

   private:
    void ReportDetection() {
        if (mDetected)
            return;

        mDetected = true;
        mCb->onInteractionDetected();
        mToken.Cancel();
    }

    const std::shared_ptr<ISessionCallback> &mCb;
    sensor::CancelToken &mToken;
    bool mDetected = false;
};

}  // namespace

ndk::ScopedAStatus Session::detectInteraction(std::shared_ptr<common::ICancellationSignal> *out) {
    return PostCancelable([this](sensor::CancelToken &token) { RunDetect(token); }, out);
}

void Session::RunDetect(sensor::CancelToken &token) {
    if (token.IsCanceled()) {
        mCb->onError(Error::CANCELED, 0);
        return;
    }

    LOGI("Starting interaction detection for user {}", mUserId);
    DetectListener listener(mCb, token);
    const sensor::Outcome outcome = mSensor->Authenticate(mUserId, 0, listener, token);
    // After a detection the operation is over; the cancel above is not an error to report.
    if (!listener.HasDetected())
        ReportOutcome(outcome);
}

// UI calls of under-display sensors: nothing to do here

ndk::ScopedAStatus Session::onPointerDown(int32_t, int32_t, int32_t, float, float) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerUp(int32_t) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onUiReady() {
    return ndk::ScopedAStatus::ok();
}

// Later versions of the interface: the context is of no use for this sensor.

ndk::ScopedAStatus Session::authenticateWithContext(
    int64_t operationId, const common::OperationContext &,
    std::shared_ptr<common::ICancellationSignal> *out) {
    return authenticate(operationId, out);
}

ndk::ScopedAStatus Session::enrollWithContext(const keymaster::HardwareAuthToken &hat,
                                              const common::OperationContext &,
                                              std::shared_ptr<common::ICancellationSignal> *out) {
    return enroll(hat, out);
}

ndk::ScopedAStatus Session::detectInteractionWithContext(
    const common::OperationContext &, std::shared_ptr<common::ICancellationSignal> *out) {
    return detectInteraction(out);
}

ndk::ScopedAStatus Session::onPointerDownWithContext(const PointerContext &) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerUpWithContext(const PointerContext &) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onContextChanged(const common::OperationContext &) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerCancelWithContext(const PointerContext &) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::setIgnoreDisplayTouches(bool) {
    return ndk::ScopedAStatus::ok();
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
