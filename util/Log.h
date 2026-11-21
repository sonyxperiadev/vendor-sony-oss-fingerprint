/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

/*
 * Logging and error reporting for the HAL: libbase's logger with std::format syntax.
 *
 *   LOGI("Enrolling fingerprint {:#x} for user {}", fid, userId);
 *   LOGE_IF(rc, "FP_POWER_ONOFF({}) failed: {}", value, strerror(errno));
 *   util::ThrowError("{} failed, rc = {}", what, rc);
 *   util::ThrowIfFailed("Power on", rc);
 *
 * The format string is checked at compile time. The tag is LOG_TAG, which a .cpp has to define
 * *before* it includes this header (libbase picks it up when it is included), always with
 * FP_LOG_TAG() so that every tag of the HAL starts the same:
 *
 *   #define LOG_TAG FP_LOG_TAG("BIX")  // "SonyFP-BIX"
 *   #include "util/Log.h"
 *
 * LOG_TAG is only expanded where libbase logs, after this header, so FP_LOG_TAG() may be used
 * before it is defined here.
 */

/** The tag of the component 'component' (a string literal): "SonyFP-<component>". */
#define FP_LOG_TAG(component) "SonyFP-" component

#include <format>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <android-base/logging.h>

namespace util {

/** std::format() with the format string checked at compile time; the LOG*() macros use it. */
template <typename... Args>
std::string Format(std::format_string<Args...> fmt, Args &&...args) {
    return std::format(fmt, std::forward<Args>(args)...);
}

/**
 * Throws std::runtime_error with a formatted message. Used for failures that make a component
 * unusable (a TZ app that does not start, a device node that cannot be opened); main() reports
 * them.
 */
template <typename... Args>
[[noreturn]] void ThrowError(std::format_string<Args...> fmt, Args &&...args) {
    throw std::runtime_error(std::format(fmt, std::forward<Args>(args)...));
}

/** ThrowError() if 'rc' is not 0: for the steps that have to succeed (initialising a sensor). */
inline void ThrowIfFailed(std::string_view what, int rc) {
    if (rc)
        ThrowError("{} failed, rc = {}", what, rc);
}

}  // namespace util

#define LOGV(...) LOG(VERBOSE) << ::util::Format(__VA_ARGS__)
#define LOGD(...) LOG(DEBUG) << ::util::Format(__VA_ARGS__)
#define LOGI(...) LOG(INFO) << ::util::Format(__VA_ARGS__)
#define LOGW(...) LOG(WARNING) << ::util::Format(__VA_ARGS__)
#define LOGE(...) LOG(ERROR) << ::util::Format(__VA_ARGS__)

// Logs nothing unless 'cond' holds. 'cond' is evaluated once.
#define LOGD_IF(cond, ...) LOG_IF(DEBUG, (cond)) << ::util::Format(__VA_ARGS__)
#define LOGI_IF(cond, ...) LOG_IF(INFO, (cond)) << ::util::Format(__VA_ARGS__)
#define LOGW_IF(cond, ...) LOG_IF(WARNING, (cond)) << ::util::Format(__VA_ARGS__)
#define LOGE_IF(cond, ...) LOG_IF(ERROR, (cond)) << ::util::Format(__VA_ARGS__)
