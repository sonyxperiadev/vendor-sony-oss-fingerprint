/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <string_view>

/*
 * The TZ app of the fingerprint sensor: the full path of its file, with the extension.
 * There is no default, the build fails if it is not set.
 *
 *   .mdt  split image (the .mdt header and the .bXX parts next to it), loaded
 *         with QSEECom_start_app()
 *   .mbn  single file, read into memory and loaded with QSEECom_start_app_V2()
 *         or through Mink
 *
 * The name of the file without the extension is the name of the TZ app. Set it in the device
 * configuration:
 *
 *   $(call soong_config_set,sony_fingerprint,tz_firmware_path,/vendor/firmware/egisap64.mdt)
 */
#ifndef FP_TZ_FIRMWARE_PATH
#error "Set the fingerprint TZ app: $(call soong_config_set,sony_fingerprint,tz_firmware_path,<path>)"
#endif

/*
 * How the TZ app is called, for the sensors that support more than QSEECom (Egistec BIX;
 * RBS always uses QSEECom):
 *
 *   qseecom  libQSEEComAPI.so (/dev/qseecom): the platforms up to and including Waipio/Parrot
 *   mink     Mink objects (smcinvoke): the platforms where the QSEECom API is only a
 *            compatibility layer over smcinvoke (Kalama), the TZ app does not answer through it.
 *            The firmware has to be a .mbn.
 *   auto     (default) the one the TZ app answers through: with /dev/smcinvoke and a .mbn the TZ
 *            app is loaded through Mink and probed; if that fails, through QSEECom. See
 *            egistec::bix::BixTrustlet::LoadAuto().
 *
 *   $(call soong_config_set,sony_fingerprint,tz_transport,mink)
 */
#ifndef FP_TZ_TRANSPORT
#define FP_TZ_TRANSPORT "auto"
#endif

namespace qsee {

/** Path of the TZ app file of the fingerprint sensor, see above. */
inline constexpr std::string_view kTzFirmware = FP_TZ_FIRMWARE_PATH;

/** How the TZ app is called: "qseecom", "mink" or "auto", see above. */
inline constexpr std::string_view kTzTransport = FP_TZ_TRANSPORT;

}  // namespace qsee
