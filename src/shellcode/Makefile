# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2026 feiyehua

CLANG ?= clang
PYTHON ?= python3
TARGET ?= armv7a-none-eabi
LINK_FLAT := link_flat.py
GEN_HEADER := gen_header.py

BINS := sep-pwn-smoke.bin sep-a8-reload.bin sep-a8-emu.bin
OBJS := $(BINS:.bin=.o)
HEADER := ../../build/sep_shellcodes.h

.PHONY: all header pwn-smoke a8-reload a8-emu clean
.SECONDARY:

all: $(BINS) $(HEADER)

header: $(HEADER)
pwn-smoke: sep-pwn-smoke.bin
a8-reload: sep-a8-reload.bin
a8-emu: sep-a8-emu.bin

$(HEADER): $(BINS) $(GEN_HEADER)
	$(PYTHON) $(GEN_HEADER) $@ \
		sep_pwn_smoke_bin=sep-pwn-smoke.bin \
		sep_a8_reload_bin=sep-a8-reload.bin \
		sep_a8_emu_bin=sep-a8-emu.bin

%.o: %.S ../a8_sep_abi.h
	$(CLANG) --target=$(TARGET) -I.. -c $< -o $@

%.bin: %.o $(LINK_FLAT)
	$(PYTHON) $(LINK_FLAT) $< $@

clean:
	rm -f $(BINS) $(OBJS) $(HEADER)
