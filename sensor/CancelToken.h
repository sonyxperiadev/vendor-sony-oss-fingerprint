/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <sys/eventfd.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>

namespace sensor {

/**
 * Cancellation of one long running operation. Besides the flag it owns an eventfd,
 * so that a thread blocked waiting for the sensor interrupt wakes up immediately.
 */
class CancelToken {
   public:
    CancelToken() : mFd(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) {
    }

    ~CancelToken() {
        if (mFd >= 0)
            close(mFd);
    }

    CancelToken(const CancelToken &)            = delete;
    CancelToken &operator=(const CancelToken &) = delete;

    /** Triggers the token: sets the flag and wakes up a Wait() that is blocked right now. */
    void Cancel() {
        mCanceled.store(true);
        if (mFd >= 0) {
            const uint64_t one = 1;
            (void)write(mFd, &one, sizeof(one));
        }
    }

    /** Whether Cancel() was called. */
    bool IsCanceled() const {
        return mCanceled.load();
    }

    /** The eventfd that becomes readable on Cancel(), for callers that poll() themselves. */
    int GetFd() const {
        return mFd;
    }

    /** What Wait() ended with. */
    enum class Result {
        kReady,     // 'fd' became readable
        kCanceled,  // the token was triggered
        kTimeout,
        kError,
    };

    /**
     * Waits until 'fd' becomes readable, the token is triggered or 'timeoutMs' passes (-1: no
     * timeout). A cancellation has priority over 'fd'. A negative 'fd' only waits for the token.
     */
    Result Wait(int fd, int timeoutMs = -1) const;

    /** Sleeps for 'ms' milliseconds unless the token is triggered meanwhile. True if it was. */
    bool WaitCanceled(int ms) const {
        return Wait(-1, ms) == Result::kCanceled;
    }

   private:
    std::atomic<bool> mCanceled{false};
    int mFd;
};

}  // namespace sensor
