/* SPDX-License-Identifier: 0BSD
 * NOT a QNX header. A minimal stand-in, written from the public QNX 8.0
 * ThreadCtl() documentation, used only to syntax-check the __QNX__ code paths
 * on a Linux host (make shimcheck). Real builds use the SDP's headers. */
#ifndef SHIM_NEUTRINO_H
#define SHIM_NEUTRINO_H
#define _NTO_TCTL_RUNMASK 4   /* value irrelevant for a syntax check */
int ThreadCtl(int cmd, void *data);
#endif
