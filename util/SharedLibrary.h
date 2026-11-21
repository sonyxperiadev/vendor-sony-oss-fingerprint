/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <string>
#include <string_view>

namespace util {

/**
 * A shared library loaded at run time with dlopen(), for the vendor libraries that not every
 * device has (libQSEEComAPI.so, libminkdescriptor.so): the HAL still starts without them and
 * only fails when it needs one.
 *
 * The library is never unloaded: the function pointers taken from it stay valid for the lifetime
 * of the process, so an object can go out of scope once its symbols are resolved.
 *
 *   const util::SharedLibrary lib("libfoo.so");
 *   auto start = lib.Get<StartFn>("foo_start");       // throws if it is missing
 *   auto extra = lib.Find<ExtraFn>("foo_extra");      // nullptr if it is missing
 */
class SharedLibrary {
   public:
    /** Loads 'name' (RTLD_NOW | RTLD_LOCAL). Throws if it cannot be loaded. */
    explicit SharedLibrary(std::string_view name);

    /** The symbol 'symbol' as a pointer of type Fn. Throws if the library does not have it. */
    template <typename Fn>
    Fn Get(std::string_view symbol) const {
        return reinterpret_cast<Fn>(Symbol(symbol, true));
    }

    /** Get() for an optional symbol: nullptr if the library does not have it. */
    template <typename Fn>
    Fn Find(std::string_view symbol) const {
        return reinterpret_cast<Fn>(Symbol(symbol, false));
    }

   private:
    /** dlsym(); throws if the symbol is missing and 'required'. */
    void *Symbol(std::string_view symbol, bool required) const;

    std::string mName;  // for the error messages
    void *mHandle;
};

}  // namespace util
