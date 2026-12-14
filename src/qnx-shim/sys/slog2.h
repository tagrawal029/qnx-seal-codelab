/* SPDX-License-Identifier: 0BSD
 * NOT a QNX header. A minimal stand-in, written from the public QNX 8.0
 * slog2_register() documentation, used only to syntax-check the __QNX__ code
 * paths on a Linux host (make shimcheck). Real builds use the SDP's headers. */
#ifndef SHIM_SLOG2_H
#define SHIM_SLOG2_H
#include <stdint.h>
typedef void *slog2_buffer_t;
typedef struct { const char *buffer_name; int num_pages; } slog2_buffer_config_t;
typedef struct {
    int num_buffers; const char *buffer_set_name; uint8_t verbosity_level;
    slog2_buffer_config_t buffer_config[4]; uint32_t max_retries;
} slog2_buffer_set_config_t;
#define SLOG2_INFO 5
int slog2_register(slog2_buffer_set_config_t *config, slog2_buffer_t *handles, uint32_t flags);
int slog2f(slog2_buffer_t buffer, uint16_t code, uint8_t severity, const char *format, ...);
#endif
