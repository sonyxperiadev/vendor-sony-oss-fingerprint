/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#include <errno.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <charconv>
#include <exception>
#include <string_view>

#include "egistec/bix/BixConfigEt617.h"
#include "egistec/bix/BixProtocol.h"
#include "egistec/bix/BixSensor.h"
#include "egistec/bix/BixTlv.h"
#include "qsee/KeymasterTrustlet.h"
#include "sensor/TemplateDir.h"

#define LOG_TAG FP_LOG_TAG("BIX")
#include "util/Log.h"

namespace egistec::bix {

using sensor::Acquired;

namespace {

/** How long the sensor needs after the reset pulse. */
constexpr useconds_t kResetSettleUs = 20 * 1000;

/** How long a failed authentication without enrolled fingerprints waits before it returns. */
constexpr int kNoEnrollmentBackoffMs = 1000;

/** Value of the properties that are switched on by writing 1. */
constexpr uint32_t kOne = 1;

/**
 * The number of accepted touches the framework is told an enrollment needs. The TZ app does not
 * report a count, only "not complete" until the last one.
 */
constexpr uint32_t kEnrollTouches = 20;

/** Largest service request of a stage that is answered. */
constexpr uint32_t kMaxServiceSize = 4096;

using util::ThrowIfFailed;

/** util::ThrowIfFailed() for a command of the TZ app. */
void ThrowIfFailed(std::string_view what, const BixTrustlet::Result &r) {
    if (!r.IsOk())
        util::ThrowError("{} failed, rc = {}, ec = {:#x}", what, r.rc, r.ec);
}

/** Data of CommandId::kSetConfig: the configuration table with the data path of 'dataDir'. */
std::vector<uint8_t> BuildConfig(std::string_view dataDir) {
    TlvWriter w;
    for (const ConfigEntry &e : kConfigEt617) {
        if (e.tag == kConfigPathTag)
            w.AddString(e.tag, PathValue(dataDir));
        else
            w.Add(e.tag, {e.data, e.len});
    }

    return w.Build();
}

/** Data of CommandId::kInitSensor. */
std::vector<uint8_t> BuildInitSensor() {
    const uint8_t a[8] = {0x02, 0, 0, 0, 0x07, 0, 0, 0};
    TlvWriter w;
    w.Add(kTagInitSensorA, a);
    w.AddU32(kTagInitSensorB, 0x30);
    w.AddU32(kTagInitSensorC, 0x320);
    w.AddU32(kTagInitSensorD, 0x1f4);
    w.AddU32(kTagInitSensorE, 0x32);
    w.AddU32(kTagInitSensorF, 1);

    return w.Build();
}

/** The hardware id from the sensor info property: "\x02ET617..." -> 0x617, 0 if it is not there. */
uint32_t ParseHwId(util::Bytes info) {
    const std::string_view text(reinterpret_cast<const char *>(info.data()), info.size());
    if (text.size() < 6 || text.substr(1, 2) != "ET")
        return 0;

    const std::string_view digits = text.substr(3, 3);
    uint32_t id                   = 0;
    std::from_chars(digits.data(), digits.data() + digits.size(), id, 16);

    return id;
}

}  // namespace

BixSensor::BixSensor(EgisFpDevice &&dev) : mDev(std::move(dev)) {
    Init();
}

void BixSensor::Init() {
    qsee::KeymasterTrustlet keymaster = qsee::KeymasterTrustlet::Load();

    ThrowIfFailed("Power up", PowerUp());

    // The TZ app answers this one with ec = 1, not 0; the result does not matter here.
    mTrustlet.Command(CommandId::kProbe);

    const qsee::MasterKey key = keymaster.GetKey();
    ThrowIfFailed("Set master key",
                  mTrustlet.Command(CommandId::kSetMasterKey,
                                    TlvWriter().Add(kTagMasterKey, util::AsBytes(key)).Build()));

    ThrowIfFailed("Init sensor", mTrustlet.Command(CommandId::kInitSensor, BuildInitSensor()));

    /*
     * when the user is not known yet, so they get this placeholder;
     * SelectUser() sets the real one later.
     */
    ThrowIfFailed("Set config", SetConfig("/sdcard"));

    const auto vbt = mTrustlet.ReadProperty(Property::kSensorVbt, 1);
    ThrowIfFailed("Read sensor vbt", vbt);
    LOGI("Sensor vbt = {:#x}", vbt.out.empty() ? 0 : vbt.out[0]);

    const auto info = mTrustlet.ReadProperty(Property::kSensorInfo, 128);
    ThrowIfFailed("Read sensor info", info);

    mHwId = ParseHwId(info.out);
    LOGI("Sensor HWID: {:x}", mHwId);

    ThrowIfFailed("Sync", mTrustlet.Command(CommandId::kSync, TlvWriter().Build()));

    ThrowIfFailed("Power down", PowerDown());
}

BixSensor::~BixSensor() {
    mDev.PowerOff();
}

int BixSensor::SetSpiPower(bool on) {
    const auto r = mTrustlet.Command(CommandId::kSpiPower,
                                     TlvWriter().AddU32(kTagSpiPowerState, on ? 1 : 0).Build());
    if (!r.IsOk())
        return r.rc ? r.rc : -EIO;

    mSpiPowered = on;

    return 0;
}

int BixSensor::PowerUp() {
    int rc = mDev.PowerOn();
    if (rc)
        return rc;

    rc = SetSpiPower(true);
    if (rc)
        return rc;

    rc = mDev.Reset();
    usleep(kResetSettleUs);

    return rc;
}

int BixSensor::PowerDown() {
    const int rc = SetSpiPower(false);
    mDev.PowerOff();

    return rc;
}

int BixSensor::SetConfig(std::string_view dataDir) {
    const auto r = mTrustlet.Command(CommandId::kSetConfig, BuildConfig(dataDir));
    if (!r.IsOk())
        LOGE("Set config failed, rc = {}, ec = {:#x}", r.rc, r.ec);

    return r.IsOk() ? 0 : (r.rc ? r.rc : -EIO);
}

int BixSensor::SetDataPath(std::string_view dataDir) {
    const auto payload = TlvWriter()
                             .AddString(kTagDataPath, PathValue(dataDir), kDataPathLength)
                             .AddU32(kTagDataPathFlags, 0)
                             .Build();
    const auto r       = mTrustlet.Command(CommandId::kSetDataPath, payload);

    return r.IsOk() ? 0 : (r.rc ? r.rc : -EIO);
}

int BixSensor::RestartTrustlet() {
    LOGI("Restarting the TZ app");
    mActiveDir.clear();
    try {
        mTrustlet.Restart();
        Init();
    } catch (const std::exception &e) {
        LOGE("Restarting the TZ app failed: {}", e.what());
        return -EIO;
    }

    return 0;
}

int BixSensor::ConfigureUser(const std::string &dir) {
    int rc = PowerUp();
    if (!rc)
        rc = SetConfig(dir);
    if (!rc) {
        const auto vbt = mTrustlet.ReadProperty(Property::kSensorVbt, 1);
        rc             = vbt.IsOk() ? 0 : (vbt.rc ? vbt.rc : -EIO);
    }

    if (!rc)
        rc = SetDataPath(dir);

    PowerDown();

    return rc;
}

int BixSensor::SelectUser(const std::string &dir) {
    if (dir == mActiveDir)
        return 0;

    sensor::EnsureTemplateDir(dir);

    /*
     * The TZ app takes the configuration of one user only: once the data path is set it refuses
     * another one (ec = 1). A switch to another user therefore starts it from scratch, like the
     * start of the HAL does (After an enroll the TZ app takes the same user again, see Enroll).
     */
    bool restarted = !mActiveDir.empty();
    int rc         = restarted ? RestartTrustlet() : 0;
    if (!rc)
        rc = ConfigureUser(dir);
    if (rc && !restarted) {
        // Whatever state the TZ app is in, a fresh start is known to take the configuration.
        LOGW("Selecting {} failed, trying again with a restarted TZ app", dir);
        rc = RestartTrustlet();
        if (!rc)
            rc = ConfigureUser(dir);
    }

    if (rc) {
        LOGE("Selecting {} failed, rc = {}", dir, rc);
        return rc;
    }

    mActiveDir = dir;

    return 0;
}

int BixSensor::ReadRegistrations(Registrations &regs) {
    const auto r = mTrustlet.ReadProperty(Property::kRegistrations, kRegistrationsOutLen);
    if (!r.IsOk())
        return r.rc ? r.rc : -EIO;

    std::vector<uint8_t> d = r.out;
    d.resize(std::max<size_t>(d.size(), kRegistrationsOutLen), 0);
    const auto parsed = ParseRegistrations(d);
    if (!parsed) {
        LOGE("Malformed registrations ({} bytes)", r.out.size());
        return -EIO;
    }

    regs = *parsed;

    return 0;
}

int BixSensor::ServeRequest(const std::vector<uint8_t> &stageOut, std::vector<uint8_t> &reply) {
    const StageHeader h = ParseStageHeader(stageOut);
    if (h.size > kMaxServiceSize) {
        LOGE("The TZ app asks for a service of {} bytes", h.size);
        return -EMSGSIZE;
    }

    const uint32_t outLen = ServiceOutLen(h);

    /*
     * QSEECom: the sensor power state goes in the dma buffer. Mink: the command has an empty
     * message (size 0, no data).
     */
    const auto r = mTrustlet.Query(
        CommandId::kServiceReply, {}, outLen,
        mTrustlet.UsesMink() ? std::vector<uint8_t>() : BuildServiceInput(mSpiPowered));
    if (!r.IsOk()) {
        LOGE("Service reply (event {}) failed, rc = {}, ec = {:#x}", h.event, r.rc, r.ec);
        return r.rc ? r.rc : -EIO;
    }

    reply = r.out;
    reply.resize(std::max<size_t>(reply.size(), outLen), 0);

    return 0;
}

int BixSensor::RunStage(CommandId command, const std::vector<uint8_t> &payload, StageResult &result,
                        const std::vector<uint8_t> &dmaIn) {
    const bool enroll     = command == CommandId::kEnrollStage;
    const uint32_t outLen = mTrustlet.UsesMink()
                                ? (enroll ? kMinkEnrollStageOutLen : kMinkVerifyStageOutLen)
                                : (enroll ? kEnrollStageOutLen : kVerifyStageOutLen);
    const auto r = mTrustlet.Query(command, payload, outLen, dmaIn.empty() ? payload : dmaIn);
    if (r.rc)
        return r.rc;

    result     = StageResult();
    result.ec  = r.ec;
    result.out = r.out;
    result.out.resize(std::max<size_t>(result.out.size(), outLen), 0);
    result.ret = ParseRet(result.out);

    if (r.ec == 0)
        return 0;

    if (r.ec != kEcService) {
        LOGE("Stage {:#x} (event {}) failed, ec = {:#x}", util::Raw(command),
             payload.empty() ? 0 : payload[0], r.ec);
        return -EIO;
    }

    return ServeRequest(result.out, result.service);
}

Wake BixSensor::WaitForFinger(CancelToken &token, bool cutSpi) {
    if (cutSpi)
        SetSpiPower(false);
    const Wake wake = mDev.WaitForFinger(token);
    if (cutSpi)
        SetSpiPower(true);

    return wake;
}

void BixSensor::ReportImage(const Ret &ret, SensorListener &listener) {
    switch (ret.image) {
        case Image::kPartial:
            listener.OnAcquired(Acquired::kPartial);
            break;
        case Image::kSlide:
            listener.OnAcquired(Acquired::kTooFast);
            break;
        case Image::kWater:
        case Image::kWet:
            listener.OnAcquired(Acquired::kDirty);
            break;
        default:
            break;
    }
}

int BixSensor::GenerateChallenge(int64_t &challenge) {
    std::lock_guard lock(mMutex);

    const auto r = mTrustlet.Query(CommandId::kChallenge, {}, sizeof(challenge));
    if (!r.IsOk() || r.out.size() < sizeof(challenge)) {
        LOGE("Challenge failed, rc = {}, ec = {:#x}", r.rc, r.ec);
        return r.rc ? r.rc : -EIO;
    }

    challenge = util::ReadOr<int64_t>(r.out, 0);

    return 0;
}

int BixSensor::Enumerate(int32_t userId, std::vector<uint32_t> &fids) {
    std::lock_guard lock(mMutex);

    fids.clear();

    int rc = SelectUser(sensor::TemplateDir(userId));
    if (rc)
        return rc;

    Registrations regs;
    rc = ReadRegistrations(regs);
    if (rc) {
        LOGE("Enumerate failed, rc = {}", rc);
        return rc;
    }

    for (uint32_t fid : regs.fid)
        if (fid)
            fids.push_back(fid);
    LOGI("{} fingerprints enrolled for user {} ({})", fids.size(), userId, regs.name);

    return 0;
}

uint64_t BixSensor::GetAuthenticatorId(int32_t userId) {
    std::lock_guard lock(mMutex);

    if (SelectUser(sensor::TemplateDir(userId)))
        return 0;

    const auto r = mTrustlet.ReadProperty(Property::kAuthenticatorId, sizeof(uint64_t));
    if (!r.IsOk() || r.out.size() < sizeof(uint64_t))
        return 0;

    return util::ReadOr<uint64_t>(r.out, 0);
}

int BixSensor::Remove(int32_t userId, uint32_t fid) {
    std::lock_guard lock(mMutex);

    int rc = SelectUser(sensor::TemplateDir(userId));
    if (rc)
        return rc;

    Registrations regs;
    rc = ReadRegistrations(regs);
    if (rc)
        return rc;

    // fid 0: remove everything.
    for (size_t slot = 0; slot < kMaxSlots; slot++) {
        if (regs.fid[slot] == 0 || (fid != 0 && regs.fid[slot] != fid))
            continue;

        const auto r = mTrustlet.Command(CommandId::kDelete,
                                         BuildDelete(static_cast<uint8_t>(slot), regs.name));
        if (!r.IsOk()) {
            LOGE("Delete of slot {} failed, rc = {}, ec = {:#x}", slot, r.rc, r.ec);
            return r.rc ? r.rc : -EIO;
        }

        LOGI("Removed fingerprint {:#x} (slot {})", regs.fid[slot], slot);
        if (fid != 0)
            return 0;
    }

    return fid == 0 ? 0 : -ENOENT;
}

Outcome BixSensor::Enroll(int32_t userId, const hw_auth_token_t &hat, SensorListener &listener,
                          CancelToken &token) {
    std::lock_guard lock(mMutex);

    static_assert(sizeof(hw_auth_token_t) == kHatSize, "hw_auth_token_t is not packed");

    const std::string dir = sensor::TemplateDir(userId);
    if (SelectUser(dir))
        return Outcome::kFailed;

    const Hat hatBytes = std::bit_cast<Hat>(hat);

    Outcome outcome    = Outcome::kFailed;
    bool stagesStarted = false;
    bool setupDone     = false;
    if (PowerUp()) {
        LOGE("Power up failed");
    } else {
        outcome = RunEnroll(dir, hatBytes, listener, token, stagesStarted, setupDone);
    }

    StageResult ignored;
    if (outcome != Outcome::kDone && stagesStarted)
        Stage(CommandId::kEnrollStage, StageEvent::kEnd, ignored);

    // Only after 0x10: the TZ app stops answering if it gets 0x1f without an enroll in progress.
    if (setupDone)
        mTrustlet.Command(CommandId::kEnrollEnd, TlvWriter().Build());

    PowerDown();

    // The user is selected again after an enroll.
    if (setupDone)
        mActiveDir.clear();

    return outcome;
}

Outcome BixSensor::RunEnroll(const std::string &dir, const Hat &hat, SensorListener &listener,
                             CancelToken &token, bool &stagesStarted, bool &setupDone) {
    /*
     * No CommandId::kSetConfig here: SelectUser() has sent it for this user and the TZ app answers
     * a second one with ec = 1; only 0x2f and 0x10 are sent.
     */
    int rc = 0;

    const auto vbt = mTrustlet.ReadProperty(Property::kSensorVbt, 1);
    if (!vbt.IsOk())
        return Outcome::kFailed;

    Registrations regs;
    if (ReadRegistrations(regs))
        return Outcome::kFailed;
    if (regs.Count() >= static_cast<size_t>(sensor::kMaxEnrollmentsPerUser))
        return Outcome::kNoSpace;

    auto r = mTrustlet.Command(CommandId::kSync, TlvWriter().Build());
    if (r.IsOk())
        r = mTrustlet.Command(CommandId::kEnrollSetup, BuildEnrollSetup(dir, hat));
    if (!r.IsOk()) {
        LOGE("Enroll setup failed, rc = {}, ec = {:#x}", r.rc, r.ec);
        return Outcome::kFailed;
    }

    setupDone = true;

    mTrustlet.ReadProperty(Property::kSensorVbt, 1);
    mTrustlet.WriteProperty(Property::kEnrollMode, util::ObjectBytes(kOne));
    const auto newFid = mTrustlet.ReadProperty(Property::kNewFid, sizeof(uint32_t));
    if (!newFid.IsOk() || newFid.out.size() < sizeof(uint32_t))
        return Outcome::kFailed;

    const auto fid = util::ReadOr<uint32_t>(newFid.out, 0);
    LOGI("Enrolling fingerprint {:#x}", fid);

    // The secure user id follows the version and the challenge in the HAT.
    const auto secureUserId = util::ReadOr<uint64_t>(hat, 9);

    /*
     * Wait for a finger, capture, add the image, wait until the finger is gone; repeat until
     * the TZ app says the template is complete.
     */
    enum class State {
        kCapture,
        kProcess,
        kFingerOff,
    };

    auto state       = State::kCapture;
    bool first       = true;
    uint32_t touches = 0;
    StageResult s;

    while (true) {
        if (token.IsCanceled())
            return Outcome::kCanceled;

        switch (state) {
            case State::kCapture:
                rc = RunStage(CommandId::kEnrollStage, BuildEventPayload(StageEvent::kCapture), s,
                              first ? BuildFirstEnrollStageInput(hat) : std::vector<uint8_t>());
                stagesStarted = true;
                first         = false;
                if (rc)
                    return Outcome::kFailed;

                if (s.ret.capture == Capture::kDone) {
                    listener.OnAcquired(Acquired::kGood);
                    state = State::kProcess;
                    break;
                }

                ReportImage(s.ret, listener);
                switch (WaitForFinger(token, false)) {
                    case Wake::kFinger:
                        break;
                    case Wake::kCanceled:
                        return Outcome::kCanceled;
                    case Wake::kTimeout:  // no timeout here
                    case Wake::kError:
                        return Outcome::kFailed;
                }
                break;

            case State::kProcess:
                if (Stage(CommandId::kEnrollStage, StageEvent::kProcess, s))
                    return Outcome::kFailed;

                if (s.ret.process == Process::kDone) {
                    StageResult end;
                    if (RunStage(CommandId::kEnrollStage, BuildEnrollEnd(secureUserId), end))
                        return Outcome::kFailed;

                    if (end.ret.update != Update::kDone) {
                        LOGE("The template was not saved (update = {})",
                             static_cast<uint32_t>(end.ret.update));
                        return Outcome::kFailed;
                    }

                    LOGI("Fingerprint {:#x} enrolled", fid);
                    listener.OnEnrollProgress(fid, 0);
                    return Outcome::kDone;
                }

                if (s.ret.process == Process::kNotComplete) {
                    touches++;
                    listener.OnEnrollProgress(
                        fid, touches < kEnrollTouches ? kEnrollTouches - touches : 1);
                } else {
                    // Redundant (the same part of the finger again) or an error of the image.
                    listener.OnAcquired(Acquired::kInsufficient);
                }

                state = State::kFingerOff;
                break;

            case State::kFingerOff:
                if (Stage(CommandId::kEnrollStage, StageEvent::kFingerOff, s))
                    return Outcome::kFailed;

                if (s.ret.image == Image::kEmpty) {
                    state = State::kCapture;
                    break;
                }

                switch (WaitForFinger(token, false)) {
                    case Wake::kFinger:
                        break;
                    case Wake::kCanceled:
                        return Outcome::kCanceled;
                    case Wake::kTimeout:  // no timeout here
                    case Wake::kError:
                        return Outcome::kFailed;
                }
                break;
        }
    }
}

Outcome BixSensor::Authenticate(int32_t userId, uint64_t operationId, SensorListener &listener,
                                CancelToken &token) {
    std::lock_guard lock(mMutex);

    const std::string dir = sensor::TemplateDir(userId);
    if (SelectUser(dir))
        return Outcome::kFailed;
    if (token.IsCanceled())
        return Outcome::kCanceled;

    /*
     * The order of a verify: init, start, the stages, and cancel if it did not end with a match;
     * the sensor is powered only from the start on.
     */
    StageResult s;
    Registrations regs;
    bool started    = false;
    Outcome outcome = Outcome::kFailed;

    /*
     * The registrations are read before the init stage as well (like Enumerate does):
     * after an enroll that is the list the TZ app is known to have.
     */
    Registrations beforeInit;
    int rc = ReadRegistrations(beforeInit);
    if (!rc)
        rc = Stage(CommandId::kVerifyStage, StageEvent::kVerifyInit, s);
    if (!rc)
        rc = ReadRegistrations(regs);
    if (!rc && regs.Count() != beforeInit.Count()) {
        LOGW("Registrations: {} before the init stage, {} after it", beforeInit.Count(),
             regs.Count());
        if (regs.Count() == 0)
            regs = beforeInit;
    }

    if (!rc && regs.Count() == 0) {
        LOGE("No fingerprints enrolled");
        /*
         * The framework starts the next authentication as soon as this one fails:
         * do not let it spin, wait a moment (a cancel ends the wait).
         */
        if (token.WaitCanceled(kNoEnrollmentBackoffMs))
            return Outcome::kCanceled;

        rc = -ENOENT;
    }

    if (!rc) {
        mTrustlet.WriteProperty(Property::kVerifyTrigger, util::ObjectBytes(kOne));
        mTrustlet.WriteProperty(Property::kOperationId, util::ObjectBytes(operationId));
        rc = PowerUp();
    }

    if (!rc)
        rc = Stage(CommandId::kVerifyStage, StageEvent::kVerifyStart, s);

    enum class State {
        kCapture,
        kProcess,
        kFingerOff,
    };

    auto state = State::kCapture;
    bool done  = false;

    while (!rc && !done) {
        if (token.IsCanceled()) {
            outcome = Outcome::kCanceled;
            break;
        }

        started = true;

        switch (state) {
            case State::kCapture:
                rc = Stage(CommandId::kVerifyStage, StageEvent::kCapture, s);
                if (rc)
                    break;

                if (s.ret.capture == Capture::kDone) {
                    state = State::kProcess;
                    break;
                }

                ReportImage(s.ret, listener);
                switch (WaitForFinger(token, true)) {
                    case Wake::kFinger:
                        break;
                    case Wake::kCanceled:
                        outcome = Outcome::kCanceled;
                        done    = true;
                        break;
                    case Wake::kTimeout:  // no timeout here
                    case Wake::kError:
                        rc = -EIO;
                        break;
                }
                break;

            case State::kProcess: {
                rc = Stage(CommandId::kVerifyStage, StageEvent::kProcess, s);
                if (rc)
                    break;

                if (s.ret.match != Match::kMatched) {
                    listener.OnAcquired(Acquired::kGood);
                    listener.OnAuthRejected();
                    state = State::kFingerOff;
                    break;
                }

                const auto slot     = ParseMatchSlot(s.out);
                const auto hatBytes = ParseServiceHat(s.service);
                if (!slot || regs.fid[*slot] == 0 || !hatBytes) {
                    LOGE("A match without a slot ({}) or a HAT",
                         slot ? static_cast<int>(*slot) : -1);
                    rc = -EIO;
                    break;
                }

                static_assert(sizeof(hw_auth_token_t) == kHatSize, "hw_auth_token_t is not packed");
                listener.OnAcquired(Acquired::kGood);
                listener.OnAuthAccepted(regs.fid[*slot], std::bit_cast<hw_auth_token_t>(*hatBytes));
                outcome = Outcome::kDone;
                done    = true;

                /*
                 * Template update, best effort. Only after the match was reported: the TZ app
                 * takes a while to update and store the template, and the user should not wait.
                 */
                StageResult update;
                Stage(CommandId::kVerifyStage, StageEvent::kVerifyUpdate, update);
                break;
            }

            case State::kFingerOff:
                rc    = Stage(CommandId::kVerifyStage, StageEvent::kFingerOff, s);
                state = State::kCapture;
                break;
        }
    }

    if (rc)
        outcome = Outcome::kFailed;

    StageResult ignored;
    if (started && outcome != Outcome::kDone)
        Stage(CommandId::kVerifyStage, StageEvent::kEnd, ignored);
    mTrustlet.WriteProperty(Property::kVerifyTrigger, util::ObjectBytes(kOne));
    PowerDown();

    return outcome;
}

}  // namespace egistec::bix
