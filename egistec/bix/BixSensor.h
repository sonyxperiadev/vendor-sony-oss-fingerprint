/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <format>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "egistec/EgisFpDevice.h"
#include "egistec/bix/BixFlow.h"
#include "egistec/bix/BixTrustlet.h"
#include "sensor/Sensor.h"

namespace egistec::bix {

using sensor::CancelToken;
using sensor::Outcome;
using sensor::Sensor;
using sensor::SensorListener;

/**
 * Egis sensor behind the "BIX" protocol: TLV commands, and a TZ app that drives enrolling
 * and verifying through a series of stages (see BIX_PROTOCOL.md, BixFlow.h and BixRet.h).
 */
class BixSensor : public Sensor {
   public:
    /** Powers the sensor and initialises it and the TZ app. Throws on failure. */
    explicit BixSensor(EgisFpDevice &&dev);

    /** Powers the sensor off. */
    ~BixSensor() override;

    /** "Egistec <hardware id>", e.g. "Egistec 0617". */
    std::string GetHardwareVersion() const override {
        return std::format("Egistec {:04x}", mHwId);
    }

    Outcome Enroll(int32_t userId, const hw_auth_token_t &hat, SensorListener &listener,
                   CancelToken &token) override;

    Outcome Authenticate(int32_t userId, uint64_t operationId, SensorListener &listener,
                         CancelToken &token) override;

    int Enumerate(int32_t userId, std::vector<uint32_t> &fids) override;

    int Remove(int32_t userId, uint32_t fid) override;

    uint64_t GetAuthenticatorId(int32_t userId) override;

    /** The TZ app hands out the challenge of the enroll HAT (CommandId::kChallenge). */
    int GenerateChallenge(int64_t &challenge) override;

   private:
    /*
     * All private methods need mMutex to be held. The ones that return int return 0 or a negative
     * error (the transport error, -EIO if the TZ app refused).
     */

    /** What a stage command returned. */
    struct StageResult {
        uint32_t ec = 0;               // status of the TZ app (kEcService: it asked for a service)
        std::vector<uint8_t> out;      // the dma-buf, at least as long as asked for
        Ret ret;                       // the result block parsed from 'out'
        std::vector<uint8_t> service;  // the answer to the service request (ec = kEcService)
    };

    /** Power the sensor on / off; the TZ app is told about it first. */
    int PowerUp();
    int PowerDown();

    /** Tells the TZ app whether the SPI of the sensor is powered (CommandId::kSpiPower). */
    int SetSpiPower(bool on);

    /** Sends the configuration table with the data path 'dataDir' (CommandId::kSetConfig). */
    int SetConfig(std::string_view dataDir);

    /** Sets the directory of the templates (CommandId::kSetDataPath). */
    int SetDataPath(std::string_view dataDir);

    /** Initialises the TZ app and the sensor. Throws. */
    void Init();

    /** Starts the TZ app again and initialises it; it forgets which user it was set up for. */
    int RestartTrustlet();

    /**
     * Tells the TZ app which user's templates to use (config, data path); powers the sensor for
     * that. Restarts the TZ app if another user was selected before.
     */
    int SelectUser(const std::string &dataDir);

    /** The steps of SelectUser() for a TZ app that has no user yet. */
    int ConfigureUser(const std::string &dataDir);

    /** Reads the registrations property: the fingerprints of the selected user. */
    int ReadRegistrations(Registrations &regs);

    /**
     * One stage command, answering the request of the TZ app if there is one. 'dmaIn' defaults to
     * the payload.
     */
    int RunStage(CommandId command, const std::vector<uint8_t> &payload, StageResult &result,
                 const std::vector<uint8_t> &dmaIn = {});

    /**
     * Answers the service request in 'stageOut' (the dma-buf of a stage that returned kEcService)
     * with CommandId::kServiceReply; the answer of the TZ app goes to 'reply'.
     */
    int ServeRequest(const std::vector<uint8_t> &stageOut, std::vector<uint8_t> &reply);

    /** RunStage() with a payload that is only the event. */
    int Stage(CommandId command, StageEvent event, StageResult &result) {
        return RunStage(command, BuildEventPayload(event), result);
    }

    /**
     * Arms the interrupt and waits for the finger; with 'cutSpi' the SPI is switched off
     * meanwhile (verify).
     */
    Wake WaitForFinger(CancelToken &token, bool cutSpi);

    /** Reports a bad image (partial, too fast, wet) of a stage to the listener. */
    static void ReportImage(const Ret &ret, SensorListener &listener);

    /**
     * The enroll flow of Enroll() from the setup to the last stage, with the sensor powered.
     * 'stagesStarted' and 'setupDone' tell Enroll() what it has to end when this fails.
     */
    Outcome RunEnroll(const std::string &dataDir, const Hat &hat, SensorListener &listener,
                      CancelToken &token, bool &stagesStarted, bool &setupDone);

    std::mutex mMutex;
    EgisFpDevice mDev;
    BixTrustlet mTrustlet;
    uint32_t mHwId   = 0;
    bool mSpiPowered = false;
    std::string mActiveDir;  // the directory the TZ app was last configured with
};

}  // namespace egistec::bix
