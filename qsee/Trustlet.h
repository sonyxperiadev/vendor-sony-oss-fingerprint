/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (C) 2018-2023 Marijn Suijten
 * Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 */

#pragma once

#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <string_view>

#include "qsee/QSEEComAPI.h"

namespace qsee {

/**
 * A TZ app loaded through libQSEEComAPI.so (loaded with dlopen, so the HAL starts on devices
 * that do not have it). Subclasses implement the protocol of one app on top of SendCommand().
 */
class Trustlet {
   public:
    /**
     * Loads the app 'appName' from the directory 'dir' (QSEECom_start_app(), split image) and
     * shares a buffer of 'sharedBufferSize' bytes with it. Throws if that fails.
     */
    Trustlet(std::string_view appName, uint32_t sharedBufferSize, std::string_view dir);

    /**
     * Loads the TZ app 'appName' from an image in memory (QSEECom_start_app_V2()). Throws if that
     * fails.
     */
    Trustlet(std::string_view appName, std::span<const uint8_t> image, uint32_t sharedBufferSize);

    /**
     * Loads the TZ app from 'firmwareFile' (full path with extension, the name of the app is the
     * file name without it), by the extension:
     *   .mdt  QSEECom_start_app(): the split image is read by the library
     *   .mbn  QSEECom_start_app_V2(): the file is read here and handed over from memory
     * Throws if that fails.
     */
    explicit Trustlet(std::string_view firmwareFile, uint32_t sharedBufferSize);

    /** Unloads the app. */
    ~Trustlet();

    /** Move-only to prevent accidental duplicate handles to the same trustlet. */
    Trustlet(Trustlet &&other) noexcept;
    Trustlet &operator=(Trustlet &&other) noexcept;

   protected:
    /**
     * The shared buffer of the app (the request and response of a command are in it), locked
     * for as long as this object lives. Dereference it to get the buffer.
     */
    class LockedBuffer {
       public:
        ~LockedBuffer();

        LockedBuffer(LockedBuffer &&other) noexcept;
        LockedBuffer &operator=(LockedBuffer &&other) noexcept;

        LockedBuffer(const LockedBuffer &)            = delete;
        LockedBuffer &operator=(const LockedBuffer &) = delete;

        /** The shared buffer. */
        void *operator*();
        const void *operator*() const;

       private:
        friend class Trustlet;
        explicit LockedBuffer(Trustlet *trustlet);

        Trustlet *mTrustlet;
    };

    /** Locks the shared buffer (blocks while another thread has it) and hands it out. */
    LockedBuffer GetLockedBuffer();

    /**
     * QSEECom_send_cmd(): sends 'sendLen' bytes of 'sendBuf', the answer goes to 'recvBuf'. Both
     * usually point into the locked shared buffer. 0 or the error of the library.
     */
    int SendCommand(const void *sendBuf, uint32_t sendLen, void *recvBuf, uint32_t recvLen);

    /**
     * QSEECom_send_modified_cmd_64(): SendCommand() with dma-bufs whose 64-bit addresses the
     * kernel patches into the request (see 'ifdData'). -ENOSYS if the library does not have it.
     */
    int SendModifiedCommand(const void *sendBuf, uint32_t sendLen, void *recvBuf, uint32_t recvLen,
                            QSEECom_ion_fd_info *ifdData);

   private:
    /** Loads the app from 'image' with QSEECom_start_app_V2(). Throws if that fails. */
    void StartFromImage(const std::string &appName, std::span<const uint8_t> image,
                        uint32_t sharedBufferSize);

    using StartAppFn    = int (*)(QSEECom_handle **handle, const char *path, const char *name,
                                  uint32_t sbSize);
    using StartAppV2Fn  = int (*)(QSEECom_handle **handle, const char *name, unsigned char *image,
                                  uint32_t imageLen, uint32_t sbSize);
    using ShutdownAppFn = int (*)(QSEECom_handle **handle);
    using SendCmdFn     = int (*)(QSEECom_handle *handle, const void *sendBuf, uint32_t sendLen,
                                  void *recvBuf, uint32_t recvLen);
    using SendModifiedCmdFn = int (*)(QSEECom_handle *handle, const void *sendBuf, uint32_t sendLen,
                                      void *recvBuf, uint32_t recvLen,
                                      QSEECom_ion_fd_info *ifdData);

    /** The entry points of libQSEEComAPI.so, resolved once. */
    struct Api {
        StartAppFn startApp                 = nullptr;  // .mdt apps
        StartAppV2Fn startAppV2             = nullptr;  // .mbn apps
        ShutdownAppFn shutdownApp           = nullptr;
        SendCmdFn sendCmd                   = nullptr;
        SendModifiedCmdFn sendModifiedCmd64 = nullptr;
    };

    /**
     * Loads libQSEEComAPI.so on the first call. Throws if it or a required entry point is missing.
     */
    static const Api &GetApi();

    std::mutex mBufferMutex;
    QSEECom_handle *mHandle = nullptr;
};

}  // namespace qsee
