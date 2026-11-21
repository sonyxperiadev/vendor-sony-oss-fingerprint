<!--
  SPDX-License-Identifier: Apache-2.0
  Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
-->

# Sony fingerprint HAL (AIDL)

Minimal `android.hardware.biometrics.fingerprint` AIDL HAL for the sensors of the Sony (SODP)
platforms, without the proprietary fingerprint libraries. It does what the framework needs:
enroll, authenticate, detect interaction, enumerate, remove, challenges, authenticator id.
No gestures, no under-display sensors.

Supported: Egistec sensors (`/dev/esfp0`), protocol **RBS** (nagara, TZ app `egista64`) and
**BIX** (columbia and later, ET617, TZ app `egisap64`, see
[`egistec/bix/BIX_PROTOCOL.md`](egistec/bix/BIX_PROTOCOL.md)). The kernel driver tells the HAL
which protocol the platform speaks (`FP_GET_PROTOCOL` of `etxxx_fp.h`, `kernel::kGetProtocol` in
`egistec/EgisFpDevice.h`); a driver without that ioctl gets BIX.

## Modules

| Module | Contents |
| --- | --- |
| `libfingerprint.sony` | Everything except `main()`: AIDL layer, sensors, TZ transport. |
| `fingerprint-service.sony` | `service/main.cpp`, the init rc and the vintf fragment. Installs as `/vendor/bin/hw/fingerprint-service.sony`, the init service is `vendor.fingerprint-sony`. |

## Layout

| Path | What it is |
| --- | --- |
| `aidl/` | `IFingerprint` / `ISession`: one worker thread per session, cancellation, callbacks. Knows nothing about vendors. |
| `sensor/` | Vendor-neutral: `Sensor` interface and `CreateSensor()` (tries the backends of `SensorFactory.cpp`), `CancelToken` (cancellation, waits that it can interrupt), `TemplateDir()` (where the templates of a user live: `/data/vendor_de/<user>/fpdata`). |
| `egistec/` | `Probe()` (present if `/dev/esfp0` exists), `EgisFpDevice` (driver interface), `rbs/` and `bix/` protocols. |
| `qsee/` | TZ transport: `Trustlet` (libQSEEComAPI.so, `QSEEComAPI.h`: its declarations), `MinkApp` (Mink objects over smcinvoke, `MinkObject.h`: the part of Qualcomm's `object.h` it needs), `DmaBuffer`, `ElfImage`, `KeymasterTrustlet` (master key for the templates), `TzApp.h` (the TZ app and its transport from the build settings). |
| `util/` | `Log.h` (libbase + `std::format`), `Bytes.h` (`std::span` helpers), `SharedLibrary` (`dlopen()` of the optional vendor libraries). |
| `service/` | `main()`, `fingerprint-sony.rc`, `fingerprint-sony.xml`. |

Adding a vendor: implement `sensor::Sensor`, write a `Probe()` that returns `nullptr` when the
hardware is absent, add it to `kBackends` in `sensor/SensorFactory.cpp`.

## Build

Add `PRODUCT_PACKAGES += fingerprint-service.sony` to the device makefile.

Settings come from the Soong config namespace `sony_fingerprint`, set in the device makefiles:

```make
# REQUIRED: the TZ app of the sensor, full path with extension (no default, the build fails
# without it). .mdt -> QSEECom_start_app(), .mbn -> QSEECom_start_app_V2() (or Mink)
$(call soong_config_set,sony_fingerprint,tz_firmware_path,/vendor/firmware/egisap64.mdt)
# OPTIONAL, Egistec BIX only: how the TZ app is called. qseecom (libQSEEComAPI.so), mink (Mink objects
# through smcinvoke; needs a .mbn) or auto (default: with /dev/smcinvoke and a .mbn, Mink if the
# TZ app answers a probe through it; otherwise QSEECom).
$(call soong_config_set,sony_fingerprint,tz_transport,auto)
```

Every log tag of the HAL is `SonyFP-<Component>` (`HAL`, `Session`, `Service`, `Sensor`,
`Templates`, `Egis`, `RBS`, `BIX`, `QSEECom`, `Mink`, `DmaBuf`, `ELF`, `Keymaster`,
`SharedLibrary`):

```console
$ adb logcat | grep SonyFP-
$ adb logcat -s SonyFP-BIX:V SonyFP-Mink:V   # one component, verbose included
```

## Code style

Format with `clang-format` (`.clang-format` of this directory). On top of that:

* Names: types and functions `PascalCase` (AIDL overrides `camelCase`), members `mX`, constants
  `kX`, parameters and locals `camelCase`, wire-layout struct fields `snake_case`.
* Errors: `int` is 0 or a negative errno, `std::optional` for "maybe a value"; failures that make
  a component unusable throw (`util::ThrowError()`).
* Documentation comments are `/** */` above the declaration, in full sentences.
* Log tags: `#define LOG_TAG FP_LOG_TAG("<Component>")` before `#include "util/Log.h"`.

## Reference

Previous version of this project: https://github.com/sonyxperiadev/vendor-sony-oss-fingerprint/tree/r-mr1
