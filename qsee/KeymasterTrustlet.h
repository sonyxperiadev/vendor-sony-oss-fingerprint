/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "qsee/Trustlet.h"

namespace qsee {

/** Size of the master key the keymaster TZ app hands out for the Egis TZ apps. */
inline constexpr size_t kMasterKeySize = 0x98;

using MasterKey = std::array<char, kMasterKeySize>;

/**
 * The "keymaster64" TZ app, only used to fetch the master key that the fingerprint TZ app
 * encrypts its templates with.
 */
class KeymasterTrustlet : public Trustlet {
   public:
    /** From the keymaster partition of this slot if there is one, else from the files. */
    static KeymasterTrustlet Load();

    /** The master key for fingerprint templates. Throws if the TZ app refuses to hand it out. */
    MasterKey GetKey();

   private:
    /** Loads the split image from the firmware files. */
    KeymasterTrustlet();

    /** Loads 'image', the ELF read from the keymaster partition. */
    explicit KeymasterTrustlet(const std::vector<uint8_t> &image);
};

}  // namespace qsee
