/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include "aidl/LockoutTracker.h"

namespace aidl::android::hardware::biometrics::fingerprint {

LockoutStatus LockoutTracker::CheckLocked(const User &u) {
    LockoutStatus status;
    if (u.permanent) {
        status.mode = LockoutMode::kPermanent;
        return status;
    }

    const auto now = std::chrono::steady_clock::now();
    if (u.until > now) {
        status.mode = LockoutMode::kTimed;
        status.remainingMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(u.until - now).count() + 1;
        status.generation = u.generation;
    }

    return status;
}

LockoutStatus LockoutTracker::Check(int32_t user) {
    std::lock_guard lock(mMutex);

    return CheckLocked(mUsers[user]);
}

LockoutStatus LockoutTracker::Fail(int32_t user) {
    std::lock_guard lock(mMutex);
    User &u = mUsers[user];

    const LockoutStatus status = CheckLocked(u);
    if (status.mode != LockoutMode::kNone)
        return status;

    ++u.failed;
    if (u.failed >= kPermanentLockoutAttempts) {
        u.permanent = true;
    } else if (u.failed % kTimedLockoutAttempts == 0) {
        u.until      = std::chrono::steady_clock::now() + kTimedLockoutDuration;
        u.generation = ++mGeneration;
    }

    return CheckLocked(u);
}

void LockoutTracker::Reset(int32_t user) {
    std::lock_guard lock(mMutex);
    User &u = mUsers[user];

    // A new generation: an old timer must not clear a later lockout.
    u            = User{};
    u.generation = ++mGeneration;
}

bool LockoutTracker::TimerValid(int32_t user, uint64_t generation) {
    std::lock_guard lock(mMutex);
    const User &u = mUsers[user];

    return u.generation == generation && !u.permanent;
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
