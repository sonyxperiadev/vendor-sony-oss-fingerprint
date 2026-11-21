<!--
  SPDX-License-Identifier: Apache-2.0
  Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
-->

# Egis BIX protocol

Notes from the traffic between userspace and the TZ app on a Sony device with an ET617 sensor
(QSEECom commands) and, for the Mink transport, on a Yodo platform (PDX-234, smcinvoke calls).
Everything marked "verified" was checked byte for byte against
the capture.

## Two generations of the Egis TZ interface

| | RBS | BIX |
| --- | --- | --- |
| Who drives a flow | the userspace side, one TZ command per step | the TZ app: stages, with state passed back and forth in a dma-buf |
| Payload | fixed structs | TLV containers |
| Code | `egistec/rbs/` | `egistec/bix/` |

Shared by both: the QSEECOM transport (`qsee::Trustlet`, `qsee::DmaBuffer`; BIX can also use
Mink, see below), the keymaster key (`qsee::KeymasterTrustlet`), and the kernel driver
`/dev/esfp0` (`egistec/EgisFpDevice.*`).

## Transport (verified)

* The TZ app is started with a shared buffer of 9216 bytes; its file comes from
  `tz_firmware_path` (`qsee/TzApp.h`). Every command is a `QSEECom_send_modified_cmd_64`
  (`qsee::Trustlet`) with the response directly behind the request.
* Layout of the request and response: see `egistec/bix/BixFrame.h`. The message carries a
  sequence number that counts up from 1 for every command.
* Commands that return data (`0xffffffff`, `0x21`, `0x11`, `0x51`, `0x5001`, `0x6001`) use a
  dma-buf; both `cmd_buf_offset` entries (0x08 and 0x10) refer to the same buffer. The request
  tells the expected size of the result in `out_len` (0x18), the response the actual one.
* A word at 0x28 of the request is 90 from the first dma-buf command on and is never cleared. It is reproduced (`BixTrustlet::mField28`), it is not known to matter.

## Mink transport (Yodo+)

On platforms where `/dev/qseecom` is only a compatibility layer over smcinvoke the TZ app answers
nothing through QSEECom. There it is loaded with Mink objects instead
(`qsee::MinkApp`, selected with `tz_transport`; with `/dev/smcinvoke` and a `.mbn`, `auto` loads
the TZ app through Mink, sends the probe `0x0fff` and falls back to QSEECom if that fails, see
`BixTrustlet::LoadAuto()`):

* `IClientEnv::open(CAppLoader_UID = 3)`, `IAppLoader::loadFromBuffer(<.mbn>)`,
  `IAppController::getAppObject()`.
* Every command is one invoke of the app object with one input buffer (16 byte header + the
  message, i.e. the part of the QSEECom request from 0x68 on) and two output buffers (the data in
  chunks of 0x800 bytes, the status). The first word of the header is the expected size of the
  result; without it the app answers a command that returns data with status 3. Input and chunk
  buffer together are at most 4096 bytes; the messages are 1024 bytes, 2048 for the
  configuration (`0x20`).
* There is no dma-buf: input that QSEECom puts in the dma-buf (the HAT of the first enroll stage)
  is the data of the message; the service reply (`0x5001`) has an empty message.
* The result block of the stages is 4 bytes shorter ("RET" 0x40, "RVT" 0x15c, no slide byte,
  the fields from 0x48 on 4 bytes earlier); the HAL asks for 88 / 372 bytes instead of 92 / 376.
  Everything behind the block moves as well: the slot of a match is at 0x60 instead of 0x64.

## TLV container (verified)

`u32 count, u32 length of the entries, count x { u32 tag, u32 length, value }`, little endian,
no padding (`BixTlv.h`).

## Commands

| Command | Use | Status |
| --- | --- | --- |
| `0x8004` | SPI power state, `{0x20070103: u32 1/0}`; 1 before the reset pulse, 0 before power off | verified |
| `0x0fff` | probe, answered with `ec = 1` | verified |
| `0x6000` | master key (`0x21040105`, 152 bytes, from keymaster) | verified |
| `0x8001` | init sensor, 6 TLV entries | verified |
| `0x0020` | configuration, 25 entries (`BixConfigEt617.h`); entry `0xa0040101` is `"PATH:<dir>"` | verified |
| `0xffffffff` | read a property, data = the tag | verified |
| `0x002f` | empty container, after the configuration | verified |
| `0x8003` | data path of the active user, `0x20040101` = `"PATH:<dir>"` padded to 256 bytes, `0x2004010a` = 0 | verified |
| `0xfffffffe` | write a property, data = the tag + the value (no TLV container) | seen |
| `0x50`, `0x51`, `0x5001`, `0x5f` | inline sensor tests during the first power up | seen, not implemented |
| `0x6001` | returns 8 bytes, the challenge of the enroll HAT (pre-enroll) | used |
| `0x21` | verify stages and its start / stop (events 0xb, 0xa, then 1, 2, 3, 7, 0xff), result block "RVT" | result block decoded |
| `0x10` | enroll setup: the HAT (72 bytes) + configuration entries (`BuildEnrollSetup()`) | decoded |
| `0x11` | enroll stages, events 1, 2, 3, 6 and 0xff, result block "RET" in the dma-buf | result block decoded |
| `0x1f` | end of an enroll | seen |
| `0x5001` | service reply after a stage answered `ec = 0xe`, see below | decoded |
| `0x3003` | delete one fingerprint slot, see below | decoded |

Properties read with `0xffffffff` (`Property` in `BixProtocol.h`): `0x011a6204` sensor vbt (1 byte,
0x94), `0x01256204` sensor info (128 bytes: `"\x02ET617"`, calibration data, the 9 byte uid; the
HAL takes its hardware id from it), `0x01022005` registrations (56 bytes, all zero in the first 40
with nothing enrolled, 105 with a user; the HAL asks for 312), `0x01022006` the id the next
enrollment gets, `0x01032104` the
authenticator id (8 bytes). `0x01276204`, `0x01286204` and `0x01296204` (one byte each, statistics
of a verify) exist as well; the HAL does not read them.

Properties written with `0xfffffffe`: `0x01084004 = u32 1` before the stages of an enroll,
`0x010b4204 = u32 1` before and after every verify, `0x01012006 = u64` the operation id of a
verify.

## Power, reset and interrupt

```
GET_RESOURCE (0x11), POWER_ONOFF(2) (0x05)
start the TZ app
0x8004(1)  ->  RESET (0x04)
... commands ...
0x8004(0)  ->  RESET_SET(0) (0x07)  ->  POWER_ONOFF(0)
```

Every wait for the finger is `INT_TRIGGER_CLOSE (0xa5)`, `INT_TRIGGER_INIT (0xa4)` with
`{mode 3, period 0, threshold 0}`, wait, `INT_TRIGGER_CLOSE`.

## Findings from the full capture (enroll, four unlocks, delete)

* `0x11` are the stages of an **enroll** (event 1 capture, 3 process, 2 finger off, 0xff end),
  `0x21` the stages of a **verify** (and its start/stop with events 0xb / 0xa). Both return a result
  block in the dma-buf, parsed by `BixRet.h` ("RET", 0x44 bytes, for 0x11; "RVT", 0x160 bytes, for
  0x21; the fields are at the same offsets). The parser reproduces the status of all 258 stages of
  the capture.
* The flow: capture (event 1) until `capture == DONE`; process
  (event 3) -> enroll: `NOT_COMPLETE` until the end, then `DONE`; finger off (event 2); wait for the
  interrupt between the steps (`CLOSE`, `INIT` level high, poll, `CLOSE`).
* A stage command can come back with `ec = 0xe`. The result block is valid then as well. It is
  always followed by one `0x5001` command from the HAL; the first word of its dma-buf is 1 (sensor
  powered) or 3 (not powered), and its `out_len` is 24 + the size in the third word of the stage's
  answer (0x1c, 0x45 or 0x65). It asks for the power state of the sensor.
* Everything below was decoded from the capture of an enroll, four unlocks and a delete (payload
  builders and parsers in `egistec/bix/BixFlow.h`).

### Enroll (`BixSensor::Enroll`)

`0x6001` (preEnroll) returns the 8 byte challenge the TZ app wants in the HAT, so `GenerateChallenge()` uses it.
Then (the configuration `0x20` with the path of the user was sent when the user was selected; the
TZ app refuses a second one): vbt, registrations (`0x01022005`), `0x2f`, **`0x10`** = TLV with the HAT
(`0x21040101`, 69 bytes + 3 zero) and the configuration entries (`BixEnrollEt617.h`), vbt, set `0x01084004 = 1`,
read `0x01022006` = the id the new fingerprint gets. The first `0x11` stage carries the HAT again in its dma-buf
(size at 0x0c, block at 0x10). Stages (event word in message and dma-buf):

```
1 capture      cap = 2 (no finger): wait for the interrupt, again; cap = 4: image taken
3 process      ec = 0xe (service), process = 1 not complete (counts one touch), 4 redundant, 5 done
2 finger off   image = 1 (empty) when the finger is gone, else wait for the interrupt and again
6 end          payload = event + TLV { 0x40040105 user block "User-<secure user id>", 0x20050101 = 0 }, update = 2
0x1f           empty container, always at the end (after 0xff when canceled)
```

The TZ app counts no touches; the HAL reports 20 until the template is complete. The TZ app takes the configuration of one user only; switching users restarts it
(`BixSensor::SelectUser`).

### Verify (`BixSensor::Authenticate`)

Order, with the sensor powered off at the start: `0x21` event `0xb`, registrations, set
`0x010b4204 = 1`, set `0x01012006` = operation id (u64, ends up in the HAT), power up, event `0xa`, then
`1` capture (cap = 2: SPI power off, wait for the interrupt, SPI power on, again), `3` process, on a match `7`;
no match: `2`, back to `1`. Cancel: `0xff`. Afterwards set `0x010b4204 = 1` again and power down.
The HAL reads the registrations before event `0xb` as well: after an enroll that is the list the
TZ app is known to have.

On a match (`match = 2`) the slot of the finger is the byte at 0x64 of the dma-buf of event 3 (a user block
follows the result block at 0x5c; 0x60 and 0x58 with the short block of the Mink platforms); the id is
`fid[slot]` of the registrations read before. The signed HAT is in the answer to the service request
of event 3 (141 bytes, `hw_auth_token_t` at 0x48).

### Service requests (`ec = 0xe`, then `0x5001`)

The stage dma-buf starts with u32 kind (1), u32 id of the pending event, u32 size, u32 size2. `0x5001` has no
payload; the dma-buf in is `u32 1` (sensor powered, 3 if not), `out_len` is `24 + size`, for event 3 (HAT) 141.
The TZ app stores the templates itself under the data path; no file access from the TZ app showed
up in the capture.

### Registrations (`0xffffffff 0x01022005`) and delete (`0x3003`)

`u32 fid[10]` (0 = free), `u8 index[10]` (slot or 0x0a), `u32 name size`, name (`User-<id>-SUID-<sensor id>`).
Delete = TLV `{0x40040105: user block}` with the slot byte and the name from the registrations
(fid 0 removes all slots, one after the other). User block (269 bytes): `u32 name length + 14`,
`u32 1`, `u8 slot`, `u32 name length + 1`, name padded to 256.

## Power and interrupt fields (found when init failed with `ec = 0x10`)

The kernel driver reads the power mode of `FP_POWER_ONOFF` from `power_on` on every platform. A HAL that only fills `int_mode` powers the sensor *off*; the TZ app then fails `0x8001` with `ec = 0x10`. `EgisFpDevice` sets
`power_on` to 1 (2 would select the higher voltage of an external LDO, no platform needed it so
far) and takes the protocol from the driver (`FP_GET_PROTOCOL`; a driver without it gets BIX).

## What is implemented

`BixSensor`: initialisation, `GenerateChallenge`, `Enroll`, `Authenticate` (also used for
`detectInteraction`), `Remove`, `Enumerate`, `GetAuthenticatorId`, over QSEECom and Mink.

All of it was tested on real devices.

Known gaps: the slot of the second and later fingers is taken from the single match in the
capture (slot 0); the dma-buf of the stages is zero except for the event; the stats properties read after a flow are not read.
