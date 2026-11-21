/* SPDX-License-Identifier: Apache-2.0 */
/*
 *  Copyright (c) 2012, The Android Open Source Project
 *  Copyright (C) 2026 Pavel Dubrova <pashadubrova@gmail.com>
 *
 *  Licensed under the Apache License, Version 2.0 (the "License"); you
 *  may not use this file except in compliance with the License.  You may
 *  obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 *  implied.  See the License for the specific language governing
 *  permissions and limitations under the License.
 */

#pragma once

/*----------------------------------------------------------------------------
 * Include Files
 * -------------------------------------------------------------------------*/
#include <stdbool.h>
#include <stdint.h>

#define QSEECOM_ALIGN_SIZE 0x40
#define QSEECOM_ALIGN_MASK (QSEECOM_ALIGN_SIZE - 1)
#define QSEECOM_ALIGN(x) ((x + QSEECOM_ALIGN_SIZE) & (~QSEECOM_ALIGN_MASK))

#ifdef __cplusplus
extern "C" {
#endif

/*----------------------------------------------------------------------------
 * Preprocessor Definitions and Constants
 * -------------------------------------------------------------------------*/
/** The memory is locked and non-pageable */
#define MEM_LOCKED 0x00000001
/** The memory is marked non-cacheable */
#define MEM_NON_CACHED 0x00000002

#define QSEECOM_APP_QUERY_FAILED -6
#define QSEECOM_APP_NOT_LOADED -5
#define QSEECOM_APP_ALREADY_LOADED -4
#define QSEECOM_LISTENER_UNREGISTERED -3
#define QSEECOM_LISTENER_ALREADY_REGISTERED -2
#define QSEECOM_LISTENER_REGISTER_FAIL -1

/*----------------------------------------------------------------------------
 * Type Declarations
 * -------------------------------------------------------------------------*/
struct QSEECom_handle {
    unsigned char *ion_sbuffer;
};

struct QSEECom_ion_fd_data {
    int32_t fd;
    uint32_t cmd_buf_offset;
};

struct QSEECom_ion_fd_info {
    struct QSEECom_ion_fd_data data[4];
};

/*----------------------------------------------------------------------------
 * Function Declarations and Documentation
 * -------------------------------------------------------------------------*/
/**
 * @brief Load a secure application into QSEE.
 *
 * @param[in/out] handle The device handle
 * @param[in] path The directory containing the app
 * @param[in] fname The filename to load
 * @param[in] sb_size Size of the shared buffer
 * @return Zero on success, negative on failure
 */
int QSEECom_start_app(struct QSEECom_handle **clnt_handle, const char *path, const char *fname,
                      uint32_t sb_size);

/**
 * @brief Load a secure application from a memory buffer holding its .mbn file.
 *
 * @param[in/out] handle The device handle
 * @param[in] fname The name of the TZ app
 * @param[in] trustlet The memory buffer with the image of the app
 * @param[in] tlen Length of that buffer
 * @param[in] sb_length Size of the shared buffer
 * @return Zero on success, negative on failure
 */
int QSEECom_start_app_V2(struct QSEECom_handle **clnt_handle, const char *fname,
                         unsigned char *trustlet, uint32_t tlen, uint32_t sb_length);

/**
 * @brief Unload a secure application.
 *
 * @param[in] handle The device handle
 * @return Zero on success, negative on failure
 */
int QSEECom_shutdown_app(struct QSEECom_handle **handle);

/**
 * @brief Load an external ELF into QSEE.
 */
int QSEECom_load_external_elf(struct QSEECom_handle **clnt_handle, const char *path,
                              const char *fname);

/**
 * @brief Unload an external ELF.
 */
int QSEECom_unload_external_elf(struct QSEECom_handle **handle);

/**
 * @brief Register an HLOS listener service.
 */
int QSEECom_register_listener(struct QSEECom_handle **handle, uint32_t lstnr_id, uint32_t sb_length,
                              uint32_t flags);

/**
 * @brief Unregister a listener service.
 */
int QSEECom_unregister_listener(struct QSEECom_handle *handle);

/**
 * @brief Send command to QSAPP and receive response.
 */
int QSEECom_send_cmd(struct QSEECom_handle *handle, void *send_buf, uint32_t sbuf_len,
                     void *rcv_buf, uint32_t rbuf_len);

/**
 * @brief Send command with DMA-BUF fd for buffer patching (64-bit addresses).
 *
 * The kernel writes the 64-bit physical address of each buffer at its cmd_buf_offset.
 *
 * @param[in] handle The device handle
 * @param[in] send_buf Send buffer
 * @param[in] sbuf_len Send buffer length
 * @param[in] rcv_buf Receive buffer
 * @param[in] rbuf_len Receive buffer length
 * @param[in] ifd_data DMA-BUF fd info for kernel address patching
 * @return Zero on success, negative on failure
 */
int QSEECom_send_modified_cmd_64(struct QSEECom_handle *handle, void *send_buf, uint32_t sbuf_len,
                                 void *resp_buf, uint32_t rbuf_len,
                                 struct QSEECom_ion_fd_info *ifd_data);

/**
 * @brief Receive request from QSAPP (for listener services).
 */
int QSEECom_receive_req(struct QSEECom_handle *handle, void *buf, uint32_t len);

/**
 * @brief Send response to QSAPP (for listener services).
 */
int QSEECom_send_resp(struct QSEECom_handle *handle, void *send_buf, uint32_t len);

/**
 * @brief Set QSEE crypto HW bandwidth.
 */
int QSEECom_set_bandwidth(struct QSEECom_handle *handle, bool high);

/**
 * @brief Query if app is loaded in QSEE.
 */
int QSEECom_app_load_query(struct QSEECom_handle *handle, char *app_name);

#ifdef __cplusplus
}
#endif
