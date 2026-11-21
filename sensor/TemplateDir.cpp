/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <string.h>
#include <sys/stat.h>

#include "sensor/TemplateDir.h"

#define LOG_TAG FP_LOG_TAG("Templates")
#include "util/Log.h"

namespace sensor {

std::string TemplateDir(int32_t userId) {
    return "/data/vendor_de/" + std::to_string(userId) + "/fpdata";
}

void EnsureTemplateDir(const std::string &dir) {
    const std::string parent = dir.substr(0, dir.rfind('/'));

    if (mkdir(parent.c_str(), 0700) && errno != EEXIST)
        LOGW("mkdir {} failed: {}", parent, strerror(errno));

    if (mkdir(dir.c_str(), 0700) && errno != EEXIST)
        LOGW("mkdir {} failed: {}", dir, strerror(errno));
}

}  // namespace sensor
