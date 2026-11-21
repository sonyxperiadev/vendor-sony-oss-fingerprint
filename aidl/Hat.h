/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <arpa/inet.h>
#include <endian.h>
#include <string.h>

#include <aidl/android/hardware/keymaster/HardwareAuthToken.h>
#include <aidl/android/hardware/keymaster/HardwareAuthenticatorType.h>
#include <hardware/hw_auth_token.h>

#ifndef HW_AUTH_TOKEN_HMAC_LEN
#define HW_AUTH_TOKEN_HMAC_LEN 32
#endif

static_assert(sizeof(hw_auth_token_t::hmac) == HW_AUTH_TOKEN_HMAC_LEN,
              "unexpected size of hw_auth_token_t::hmac");

namespace aidl::android::hardware::biometrics::fingerprint {

/*
 * The TZ app speaks the legacy hw_auth_token_t (authenticator type and timestamp in network byte
 * order), the AIDL interface uses HardwareAuthToken.
 */

/** AIDL -> TZ app. False if the MAC does not have the size of hw_auth_token_t::hmac. */
inline bool ToHwAuthToken(const keymaster::HardwareAuthToken &in, hw_auth_token_t &out) {
    if (in.mac.size() != HW_AUTH_TOKEN_HMAC_LEN)
        return false;

    out                    = {};
    out.version            = HW_AUTH_TOKEN_VERSION;
    out.challenge          = static_cast<uint64_t>(in.challenge);
    out.user_id            = static_cast<uint64_t>(in.userId);
    out.authenticator_id   = static_cast<uint64_t>(in.authenticatorId);
    out.authenticator_type = htonl(static_cast<uint32_t>(in.authenticatorType));
    out.timestamp          = htobe64(static_cast<uint64_t>(in.timestamp.milliSeconds));
    memcpy(out.hmac, in.mac.data(), HW_AUTH_TOKEN_HMAC_LEN);

    return true;
}

/** TZ app -> AIDL. */
inline keymaster::HardwareAuthToken ToAidlHat(const hw_auth_token_t &in) {
    keymaster::HardwareAuthToken out;
    out.challenge       = static_cast<int64_t>(in.challenge);
    out.userId          = static_cast<int64_t>(in.user_id);
    out.authenticatorId = static_cast<int64_t>(in.authenticator_id);
    out.authenticatorType =
        static_cast<keymaster::HardwareAuthenticatorType>(ntohl(in.authenticator_type));
    out.timestamp.milliSeconds = static_cast<int64_t>(be64toh(in.timestamp));
    out.mac.assign(in.hmac, in.hmac + HW_AUTH_TOKEN_HMAC_LEN);

    return out;
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
