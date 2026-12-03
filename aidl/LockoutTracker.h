/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>

namespace aidl::android::hardware::biometrics::fingerprint {

/**
 * With the AIDL interface the HAL does the lockout: the framework only keeps what it is told by
 * onLockoutTimed(), onLockoutPermanent() and onLockoutCleared(). The rules are: every 5 failed
 * attempts lock the sensor for 30 seconds, 20 failed attempts lock it until the next strong
 * authentication (resetLockout()).
 */
inline constexpr int kTimedLockoutAttempts     = 5;
inline constexpr int kPermanentLockoutAttempts = 20;
inline constexpr std::chrono::milliseconds kTimedLockoutDuration{30000};

enum class LockoutMode {
    kNone,
    kTimed,
    kPermanent,
};

/** The lockout state of one user. */
struct LockoutStatus {
    LockoutMode mode    = LockoutMode::kNone;
    int64_t remainingMs = 0;  // of a timed lockout
    uint64_t generation = 0;  // of the lockout, see LockoutTracker::TimerValid()
};

/**
 * Counts the failed attempts of every user. One object is shared by all sessions of the HAL:
 * a new session must not give the user another set of attempts. Thread safe.
 */
class LockoutTracker {
   public:
    /** The current lockout state of 'user'. */
    LockoutStatus Check(int32_t user);

    /** Counts a failed attempt. No attempt is counted while the user is locked out already. */
    LockoutStatus Fail(int32_t user);

    /** Clears the lockout: a successful authentication, or resetLockout(). */
    void Reset(int32_t user);

    /** Whether the timer started for 'generation' still has to clear the lockout. */
    bool TimerValid(int32_t user, uint64_t generation);

   private:
    struct User {
        int failed          = 0;
        bool permanent      = false;
        uint64_t generation = 0;
        std::chrono::steady_clock::time_point until{};
    };

    /** Check() with mMutex held. */
    static LockoutStatus CheckLocked(const User &u);

    std::mutex mMutex;
    std::map<int32_t, User> mUsers;
    uint64_t mGeneration = 0;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint
