/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <poll.h>
#include <string.h>

#include "sensor/CancelToken.h"

#define LOG_TAG FP_LOG_TAG("Sensor")
#include "util/Log.h"

namespace sensor {

CancelToken::Result CancelToken::Wait(int fd, int timeoutMs) const {
    if (IsCanceled())
        return Result::kCanceled;

    // poll() skips an entry with a negative fd.
    struct pollfd fds[2] = {
        {.fd = fd, .events = POLLIN, .revents = 0},
        {.fd = mFd, .events = POLLIN, .revents = 0},
    };

    int rc;
    do {
        rc = poll(fds, 2, timeoutMs);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        LOGE("poll failed: {}", strerror(errno));
        return Result::kError;
    }

    if ((fds[1].revents & POLLIN) || IsCanceled())
        return Result::kCanceled;
    if (fds[0].revents & POLLIN)
        return Result::kReady;

    return Result::kTimeout;
}

}  // namespace sensor
