/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <dlfcn.h>

#include <string>

#include "util/SharedLibrary.h"

#define LOG_TAG FP_LOG_TAG("SharedLibrary")
#include "util/Log.h"

namespace util {

SharedLibrary::SharedLibrary(std::string_view name)
    : mName(name), mHandle(dlopen(mName.c_str(), RTLD_NOW | RTLD_LOCAL)) {
    if (!mHandle)
        ThrowError("Failed to load {}: {}", mName, dlerror());
    LOGV("Loaded {}", mName);
}

void *SharedLibrary::Symbol(std::string_view symbol, bool required) const {
    // dlsym() wants a NUL terminated name.
    const std::string name(symbol);
    void *address = dlsym(mHandle, name.c_str());
    if (!address && required)
        ThrowError("{} has no {}: {}", mName, name, dlerror());
    LOGI_IF(!address, "{} has no {} (optional)", mName, name);

    return address;
}

}  // namespace util
