/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef ANDROIDDUMP_ADB_H
#define ANDROIDDUMP_ADB_H

#include <glib.h>
#include <wsutil/strtoi.h>

/* Keep androiddump discovery and the GUI device monitor on the same server. */
static inline uint16_t androiddump_adb_port(void)
{
    const char *value = g_getenv("ANDROID_ADB_SERVER_PORT");
    uint16_t port;
    return value && ws_strtou16(value, NULL, &port) && port ? port : 5037;
}

#endif
