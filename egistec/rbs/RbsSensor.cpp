/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2019-2020 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <unistd.h>

#include <algorithm>

#include "egistec/rbs/RbsSensor.h"
#include "sensor/TemplateDir.h"

#define LOG_TAG FP_LOG_TAG("RBS")
#include "util/Log.h"

namespace egistec::rbs {

using sensor::Acquired;

namespace {

/** How long the sensor needs after the calibration. */
constexpr useconds_t kCalibrationDelayUs = 30'000;

/** How long enrolling waits for the next touch before it gives up. */
constexpr int kEnrollTimeoutMs = 60'000;

}  // namespace

RbsSensor::RbsSensor(EgisFpDevice &&dev) : mDev(std::move(dev)) {
    qsee::KeymasterTrustlet keymaster = qsee::KeymasterTrustlet::Load();

    util::ThrowIfFailed("Power on", mDev.Enable());

    mMasterKey = keymaster.GetKey();

    /*
     * when the user is not known yet, so they get this placeholder;
     * SelectUser() sets the real one later.
     */
    util::ThrowIfFailed("SetDataPath", mTrustlet.SetDataPath("/sdcard"));
    util::ThrowIfFailed("SetMasterKey", mTrustlet.SetMasterKey(mMasterKey));
    util::ThrowIfFailed("InitializeSensor", mTrustlet.InitializeSensor());
    util::ThrowIfFailed("InitializeAlgo", mTrustlet.InitializeAlgo());
    util::ThrowIfFailed("Calibrate", mTrustlet.Calibrate());

    usleep(kCalibrationDelayUs);

    mHwId = mTrustlet.GetHwId();
    LOGI("Sensor HWID: {:x}", mHwId);

    Sleep();
}

RbsSensor::~RbsSensor() {
    int rc = mTrustlet.UninitializeSensor();
    LOGE_IF(rc, "UninitializeSensor failed with rc = {}", rc);

    rc = mTrustlet.UninitializeAlgo();
    LOGE_IF(rc, "UninitializeAlgo failed with rc = {}", rc);

    rc = mTrustlet.UninitializeSdk();
    LOGE_IF(rc, "UninitializeSdk failed with rc = {}", rc);

    mDev.Disable();
}

void RbsSensor::Sleep() {
    const int rc = mTrustlet.SetWorkMode(WorkMode::kSleep);
    LOGE_IF(rc, "SetWorkMode(Sleep) failed, rc = {}", rc);
}

int RbsSensor::SelectUser(int32_t userId, const std::string &dir) {
    if (dir == mActiveDir)
        return 0;

    sensor::EnsureTemplateDir(dir);

    const int rc = mTrustlet.SetUserDataPath(userId, dir);
    if (rc) {
        LOGE("Selecting {} failed, rc = {}", dir, rc);
        return rc;
    }

    mActiveDir = dir;

    return 0;
}

Outcome RbsSensor::Authenticate(int32_t userId, uint64_t operationId, SensorListener &listener,
                                CancelToken &token) {
    std::lock_guard lock(mMutex);

    int rc = SelectUser(userId, sensor::TemplateDir(userId));
    if (rc)
        return Outcome::kFailed;

    uint32_t count = 0;
    rc             = mTrustlet.GetEnrolledCount(count);
    if (rc) {
        LOGE("GetEnrolledCount failed, rc = {}", rc);
        return Outcome::kFailed;
    }

    LOGI("Have {} enrolled fingers", count);
    if (count == 0) {
        LOGE("Authentication requested without enrolled fingerprints");
        return Outcome::kFailed;
    }

    rc = mTrustlet.InitializeIdentify();
    if (rc) {
        LOGE("InitializeIdentify failed, rc = {}", rc);
        return Outcome::kFailed;
    }

    enum class State {
        kWaitFingerDown,
        kGetImage,
        kIdentify,
        kWaitFingerLost,
    };

    State state     = State::kWaitFingerDown;
    Outcome outcome = Outcome::kDone;
    bool matched    = false;
    bool updated    = false;

    IdentifyResult result{};
    ImageResult image{};

    while (!matched && outcome == Outcome::kDone) {
        if (token.IsCanceled()) {
            outcome = Outcome::kCanceled;
            break;
        }

        switch (state) {
            case State::kWaitFingerDown:
                rc = mTrustlet.SetWorkMode(WorkMode::kDetect);
                if (rc)
                    break;

                switch (mDev.WaitForFinger(token, -1)) {
                    case Wake::kFinger:
                        state = State::kGetImage;
                        break;
                    case Wake::kCanceled:
                        outcome = Outcome::kCanceled;
                        break;
                    case Wake::kTimeout:
                        outcome = Outcome::kTimeout;
                        break;
                    case Wake::kError:
                        rc = -EIO;
                        break;
                }
                break;

            case State::kGetImage:
                rc = mTrustlet.GetImage(image);
                if (rc)
                    break;

                state = State::kWaitFingerLost;

                switch (image) {
                    case ImageResult::kGood:
                        listener.OnAcquired(Acquired::kGood);
                        state = State::kIdentify;
                        break;

                    case ImageResult::kTooFast:
                        listener.OnAcquired(Acquired::kTooFast);
                        break;

                    case ImageResult::kImagerDirty:
                    case ImageResult::kImagerDirty9:
                        listener.OnAcquired(Acquired::kDirty);
                        break;

                    case ImageResult::kPartial:
                        listener.OnAcquired(Acquired::kPartial);
                        break;

                    case ImageResult::kMediocre:
                        // Good enough to identify, but a match is not accepted.
                        image = ImageResult::kImagerDirty;
                        listener.OnAcquired(Acquired::kGood);
                        state = State::kIdentify;
                        break;

                    default:
                        state = State::kWaitFingerDown;
                        break;
                }
                break;

            case State::kIdentify:
                rc = mTrustlet.Identify(userId, operationId, result);
                if (rc)
                    break;

                if (result.status == 0) {
                    if (image == ImageResult::kImagerDirty) {
                        LOGW("State::kIdentify matched with a dirty image, ignoring");
                        listener.OnAcquired(Acquired::kDirty);
                    } else {
                        matched = true;
                    }
                } else {
                    listener.OnAuthRejected();
                }

                /*
                 * Report a match right away: updating and saving the template takes the TZ app a
                 * while, and the user should not wait for it.
                 */
                if (matched) {
                    LOGI("Authentication successful: fid = {}", result.match_id);
                    listener.OnAuthAccepted(result.match_id, result.hat);
                }

                rc = mTrustlet.UpdateTemplate(updated);
                if (!rc && updated)
                    rc = mTrustlet.SaveTemplate();

                if (matched && rc) {
                    // The match was already reported, an error now must not turn it into a failure.
                    LOGE("Updating the template after a match failed, rc = {}", rc);
                    rc = 0;
                }

                state = State::kWaitFingerLost;
                break;

            case State::kWaitFingerLost:
                rc = mTrustlet.SetSpiState(1);
                if (rc)
                    break;

                rc = mTrustlet.IsFingerLost(30, image);
                if (rc)
                    break;

                if (image == ImageResult::kLost) {
                    rc    = mTrustlet.SetSpiState(0);
                    state = State::kWaitFingerDown;
                    break;
                }

                switch (mDev.WaitForFinger(token, -1)) {
                    case Wake::kFinger:
                        rc    = mTrustlet.SetSpiState(0);
                        state = State::kWaitFingerDown;
                        break;
                    case Wake::kCanceled:
                        outcome = Outcome::kCanceled;
                        break;
                    case Wake::kTimeout:
                        outcome = Outcome::kTimeout;
                        break;
                    case Wake::kError:
                        rc = -EIO;
                        break;
                }
                break;
        }

        if (rc == kRetResetSensor) {
            LOGW("Resetting device...");
            rc = mDev.Reset();
            LOGE_IF(rc, "Device reset failed, rc = {}", rc);
        }

        if (rc)
            outcome = Outcome::kFailed;
    }

    mTrustlet.SetSpiState(0);
    const int finalizeRc = mTrustlet.FinalizeIdentify();
    Sleep();

    // The loop ends without an error only on a match, which was already reported: only log.
    LOGE_IF(finalizeRc, "FinalizeIdentify failed, rc = {}", finalizeRc);

    return outcome;
}

Outcome RbsSensor::Enroll(int32_t userId, const hw_auth_token_t &hat, SensorListener &listener,
                          CancelToken &token) {
    std::lock_guard lock(mMutex);

    int rc = SelectUser(userId, sensor::TemplateDir(userId));
    if (rc)
        return Outcome::kFailed;

    rc = mTrustlet.CheckAuthToken(hat);
    if (rc) {
        LOGE("Auth token invalid, rc = {}", rc);
        return Outcome::kFailed;
    }

    rc = mTrustlet.CheckSecureId(userId, hat.user_id);
    if (rc) {
        LOGE("Secure id invalid, rc = {}", rc);
        LOGW("Not removing fingerprints. Delete the database only after investigating the issue.");
        return Outcome::kFailed;
    }

    uint32_t newPrintId = 0;
    rc                  = mTrustlet.GetNewPrintId(userId, newPrintId);
    if (rc == -ENOSPC) {
        LOGE("No space for a new fingerprint");
        return Outcome::kNoSpace;
    }

    if (rc) {
        LOGE("GetNewPrintId failed, rc = {}", rc);
        return Outcome::kFailed;
    }

    LOGI("New print id = {}", newPrintId);

    rc = mTrustlet.InitializeEnroll();
    if (rc) {
        LOGE("InitializeEnroll failed, rc = {}", rc);
        return Outcome::kFailed;
    }

    enum class State {
        kWaitFingerDown,
        kGetImage,
        kEnrollStep,
        kWaitFingerLost,
    };

    State state     = State::kWaitFingerDown;
    Outcome outcome = Outcome::kDone;

    int fingerState    = 0;
    int percentageDone = 0;
    int stepsDone      = 0;
    int stepsNeeded    = 10;

    EnrollResult enrollResult{};
    ImageResult image{};

    while (percentageDone < 100 && outcome == Outcome::kDone) {
        if (token.IsCanceled()) {
            outcome = Outcome::kCanceled;
            break;
        }

        switch (state) {
            case State::kWaitFingerDown:
                rc = mTrustlet.SetWorkMode(WorkMode::kDetect);
                if (rc)
                    break;

                switch (mDev.WaitForFinger(token, kEnrollTimeoutMs)) {
                    case Wake::kFinger:
                        fingerState = 1;
                        state       = State::kGetImage;
                        break;
                    case Wake::kCanceled:
                        outcome = Outcome::kCanceled;
                        break;
                    case Wake::kTimeout:
                        outcome = Outcome::kTimeout;
                        break;
                    case Wake::kError:
                        rc = -EIO;
                        break;
                }
                break;

            case State::kGetImage:
                rc = mTrustlet.GetImage(image);
                if (rc)
                    break;

                state = State::kWaitFingerLost;

                switch (image) {
                    case ImageResult::kGood:
                        listener.OnAcquired(Acquired::kGood);
                        state = State::kEnrollStep;
                        break;

                    case ImageResult::kTooFast:
                        listener.OnAcquired(Acquired::kTooFast);
                        break;

                    case ImageResult::kPartial:
                        listener.OnAcquired(Acquired::kPartial);
                        break;

                    case ImageResult::kImagerDirty:
                    case ImageResult::kImagerDirty9:
                        listener.OnAcquired(Acquired::kDirty);
                        break;

                    default:
                        state = State::kWaitFingerDown;
                        break;
                }
                break;

            case State::kEnrollStep:
                rc = mTrustlet.Enroll(fingerState, 0, enrollResult);
                if (rc)
                    break;

                LOGI("Enroll status = {}, progress = {}%, dx = {}, dy = {}, score = {}",
                     (int)enrollResult.status, enrollResult.percentage, enrollResult.dx,
                     enrollResult.dy, enrollResult.score);

                fingerState    = 0;
                state          = State::kWaitFingerLost;
                percentageDone = enrollResult.percentage;

                switch (enrollResult.status) {
                    case ImageResult::kGood:
                        ++stepsDone;

                        if (percentageDone > 0)
                            stepsNeeded = (100 * stepsDone + percentageDone - 1) / percentageDone;

                        if (percentageDone < 100)
                            listener.OnEnrollProgress(newPrintId,
                                                      std::max(stepsNeeded - stepsDone, 1));
                        break;

                    case ImageResult::kDetected1:
                    case ImageResult::kDetected3:
                    case ImageResult::kNothing:
                        break;

                    case ImageResult::kImagerDirty:
                    case ImageResult::kImagerDirty9:
                        listener.OnAcquired(Acquired::kDirty);
                        break;

                    case ImageResult::kPartial:
                        listener.OnAcquired(Acquired::kPartial);
                        break;

                    default:
                        LOGE("Unknown enroll state {}", (int)enrollResult.status);
                        rc = -1;
                        break;
                }
                break;

            case State::kWaitFingerLost:
                rc = mTrustlet.SetSpiState(1);
                if (rc)
                    break;

                rc = mTrustlet.IsFingerLost(30, image);
                if (rc)
                    break;

                if (image == ImageResult::kLost) {
                    fingerState = 2;

                    rc = mTrustlet.Calibrate();
                    LOGE_IF(rc, "Recalibration failed, rc = {}", rc);

                    rc = mTrustlet.Enroll(fingerState, 0, enrollResult);
                    if (rc)
                        break;

                    rc = mTrustlet.SetSpiState(0);
                    if (rc)
                        break;

                    state = State::kWaitFingerDown;
                    break;
                }

                switch (mDev.WaitForFinger(token, kEnrollTimeoutMs)) {
                    case Wake::kFinger:
                        break;
                    case Wake::kCanceled:
                        outcome = Outcome::kCanceled;
                        break;
                    case Wake::kTimeout:
                        outcome = Outcome::kTimeout;
                        break;
                    case Wake::kError:
                        rc = -EIO;
                        break;
                }
                break;
        }

        if (rc == kRetResetSensor) {
            LOGW("Resetting device...");
            rc = mDev.Reset();
            LOGE_IF(rc, "Device reset failed, rc = {}", rc);
        }

        if (rc)
            outcome = Outcome::kFailed;
    }

    LOGI("Enroll finalizing, progress = {}%", percentageDone);

    mTrustlet.SetSpiState(0);
    const int finalizeRc = mTrustlet.FinalizeEnroll();
    Sleep();

    if (outcome != Outcome::kDone)
        return outcome;

    if (finalizeRc) {
        LOGE("FinalizeEnroll failed, rc = {}", finalizeRc);
        return Outcome::kFailed;
    }

    rc = mTrustlet.SaveEnrolledPrint(userId, newPrintId);
    if (rc) {
        LOGE("SaveEnrolledPrint failed, rc = {}", rc);
        return Outcome::kFailed;
    }

    listener.OnEnrollProgress(newPrintId, 0);

    return Outcome::kDone;
}

int RbsSensor::Enumerate(int32_t userId, std::vector<uint32_t> &fids) {
    std::lock_guard lock(mMutex);

    int rc = SelectUser(userId, sensor::TemplateDir(userId));
    if (rc)
        return rc;

    rc = mTrustlet.GetPrintIds(userId, fids);
    LOGE_IF(rc, "GetPrintIds failed, rc = {}", rc);

    return rc;
}

int RbsSensor::Remove(int32_t userId, uint32_t fid) {
    std::lock_guard lock(mMutex);

    int rc = SelectUser(userId, sensor::TemplateDir(userId));
    if (rc)
        return rc;

    LOGI("Deleting print {}", fid);
    rc = mTrustlet.RemovePrint(userId, fid);
    LOGE_IF(rc, "RemovePrint failed, rc = {}", rc);

    return rc;
}

uint64_t RbsSensor::GetAuthenticatorId(int32_t userId) {
    std::lock_guard lock(mMutex);

    if (SelectUser(userId, sensor::TemplateDir(userId)))
        return 0;

    const uint64_t id = mTrustlet.GetAuthenticatorId();

    // The TZ app returns -1 while there are no enrolled prints.
    return id == static_cast<uint64_t>(-1) ? 0 : id;
}

}  // namespace egistec::rbs
