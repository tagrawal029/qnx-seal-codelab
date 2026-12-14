# SPDX-License-Identifier: 0BSD
# Build the codelab programs for a QNX 8.0 target (needs the SDP environment:
# `source ~/qnx800/qnxsdp-env.sh`) or for the Linux host (portable parts only).
#
#   make                 QNX x86_64 binaries in build/x86_64/
#   make ARCH=aarch64le  QNX binaries for Raspberry Pi 5 in build/aarch64le/
#   make deploy          copy QNX binaries + scripts to the target over ssh
#   make host test       build with gcc on Linux and run the host tests

ARCH   ?= x86_64
QCC    ?= qcc
QFLAGS ?= -Vgcc_nto$(ARCH) -O2 -Wall
CC     ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -pthread

TARGET ?= root@127.0.0.1
PORT   ?= 10022

PROGS  = sealrec sealverify intruder
QDIR   = build/$(ARCH)
HDIR   = build/host

all: qnx

qnx: $(addprefix $(QDIR)/,$(PROGS))

$(QDIR)/sealrec: sealrec.c seal.c seal.h
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ sealrec.c seal.c -lslog2
$(QDIR)/sealverify: sealverify.c seal.c seal.h
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ sealverify.c seal.c
$(QDIR)/intruder: intruder.c
	@mkdir -p $(QDIR)
	$(QCC) $(QFLAGS) -o $@ intruder.c

host: $(addprefix $(HDIR)/,$(PROGS))

$(HDIR)/sealrec: sealrec.c seal.c seal.h
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ sealrec.c seal.c
$(HDIR)/sealverify: sealverify.c seal.c seal.h
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ sealverify.c seal.c
$(HDIR)/intruder: intruder.c
	@mkdir -p $(HDIR)
	$(CC) $(CFLAGS) -o $@ intruder.c

test: host
	sh ./test_host.sh

deploy: qnx
	ssh -p $(PORT) $(TARGET) 'mkdir -p seal'
	scp -P $(PORT) $(addprefix $(QDIR)/,$(PROGS)) seal-mount.sh $(TARGET):seal/

clean:
	rm -rf build

.PHONY: all qnx host test deploy clean

# Syntax-check the #ifdef __QNX__ branches on Linux using qnx-shim/ (our own
# minimal stand-in declarations, not QNX headers). Compiles, does not link.
shimcheck:
	$(CC) $(CFLAGS) -D__QNX__ -Iqnx-shim -fsyntax-only sealrec.c
	$(CC) $(CFLAGS) -D__QNX__ -Iqnx-shim -fsyntax-only seal.c sealverify.c intruder.c
	@echo "shimcheck: QNX code paths parse and type-check"

.PHONY: shimcheck
