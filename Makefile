# SPDX-License-Identifier: GPL-2.0-only

ifndef HOST_OS
	HOST_OS := $(shell uname -s)
endif

ifeq ($(HOST_OS),Darwin)
	EMBEDDED_CC         ?= xcrun -sdk iphoneos clang
	STRIP               ?= strip
else ifeq ($(HOST_OS),Linux)
	EMBEDDED_CC         ?= clang
	EMBEDDED_LDFLAGS    ?= -fuse-ld=/usr/bin/ld64
	STRIP               ?= cctools-strip
else
	$(error Unsupported HOST_OS: $(HOST_OS))
endif

PONGO_DIR               ?= PongoOS

NEWLIB_INSTALLED_INC    := $(PONGO_DIR)/newlib/aarch64-none-darwin/include
NEWLIB_SRC_INC          := $(PONGO_DIR)/newlib/src/newlib/libc/include
NEWLIB_SRC_MACH_INC     := $(PONGO_DIR)/newlib/src/newlib/libc/machine/aarch64

ifneq ($(wildcard $(NEWLIB_INSTALLED_INC)/stdio.h),)
	NEWLIB_INC_FLAGS    := -isystem $(NEWLIB_INSTALLED_INC)
else
	NEWLIB_INC_FLAGS    := -isystem $(NEWLIB_SRC_MACH_INC) -isystem $(NEWLIB_SRC_INC) \
		-D_WANT_REENT_GLOBAL_STDIO_STREAMS=1 \
		-D_WANT_IO_C99_FORMATS=1 \
		-D_WANT_IO_LONG_LONG=1 \
		-D_LDBL_EQ_DBL=1 \
		-D_REENT_CHECK_VERIFY=1 \
		-D_ATEXIT_DYNAMIC_ALLOC=1 \
		-D_FVWRITE_IN_STREAMIO=1 \
		-D_FSEEK_OPTIMIZATION=1 \
		-D_UNBUF_STREAM_OPT=1
endif

SRC                     := src
SHELLCODE_DIR           := $(SRC)/shellcode
BUILD                   := build
SHELLCODE_HDR           := $(BUILD)/sep_shellcodes.h

WARN_FLAGS              := -Wall -Wextra -Wshadow -Wstrict-prototypes -Werror=incompatible-function-pointer-types
EMBEDDED_LD_FLAGS       ?= -nostdlib -static -Wl,-fatal_warnings -Wl,-dead_strip -Wl,-Z $(EMBEDDED_LDFLAGS)
EMBEDDED_CC_FLAGS       ?= --target=arm64-apple-ios12.0 -std=gnu17 $(WARN_FLAGS) -O3 -flto -ffreestanding -U__nonnull -nostdlibinc -DTARGET_OS_OSX=0 -DTARGET_OS_MACCATALYST=0 -D_GNU_SOURCE -D__DYNAMIC_REENT__ $(NEWLIB_INC_FLAGS) $(EMBEDDED_LD_FLAGS) $(EMBEDDED_CFLAGS)

PONGO_INC_FLAGS         := -isystem $(PONGO_DIR)/include -isystem $(PONGO_DIR)/apple-include -isystem $(PONGO_DIR)/src/kernel -isystem $(PONGO_DIR)/src/drivers
MODULE_LDFLAGS          ?= -Wl,-kext
MODULE_CC_FLAGS         ?= -I$(SRC) -I$(BUILD) $(PONGO_INC_FLAGS) $(MODULE_LDFLAGS)

MODULE_SRCS             := $(addprefix $(SRC)/,module.c a8_mailbox.c a8_sep_cli.c a8_parse.c a8_der.c a8_sep_exploit.c a8_sep_ops.c nvram_art.c fast_copy.S)
MODULE_HDRS             := $(addprefix $(SRC)/,a8_sep.h a8_sep_abi.h a8_parse.h a8_der.h nvram_art.h)
PYTHON                  ?= python3

SHELLCODE_DEPS          := \
	$(SRC)/a8_sep_abi.h \
	$(SHELLCODE_DIR)/Makefile \
	$(SHELLCODE_DIR)/link_flat.py \
	$(SHELLCODE_DIR)/gen_header.py \
	$(SHELLCODE_DIR)/sep-pwn-smoke.S \
	$(SHELLCODE_DIR)/sep-a8-reload.S \
	$(SHELLCODE_DIR)/sep-a8-emu.S

.PHONY: all clean shellcode check-symbols

all: $(BUILD)/sep-module

shellcode: $(SHELLCODE_HDR)

$(SHELLCODE_HDR): $(SHELLCODE_DEPS)
	$(MAKE) -C $(SHELLCODE_DIR)

$(BUILD):
	mkdir -p $@

$(BUILD)/sep-module: Makefile $(SHELLCODE_HDR) $(MODULE_SRCS) $(MODULE_HDRS) | $(BUILD)
	@test -f "$(PONGO_DIR)/src/kernel/pongo.h" || { echo "Error: PongoOS not found at '$(PONGO_DIR)'. Run ./build.sh or pass PONGO_DIR=<path>." >&2; exit 1; }
	$(EMBEDDED_CC) -o $@ $(EMBEDDED_CC_FLAGS) $(MODULE_CC_FLAGS) $(MODULE_SRCS)
	$(STRIP) -x $@

clean:
	rm -rf $(BUILD)
	$(MAKE) -C $(SHELLCODE_DIR) clean

check-symbols: $(BUILD)/sep-module
	@$(PYTHON) -c 'import re, subprocess, sys; \
		modload = open("$(PONGO_DIR)/src/dynamic/modload.c").read(); \
		exports = set("_" + m for m in re.findall(r"^\s*PONGO_EXPORT(?:_RENAME)?\(([^,\)]+)", modload, re.M)); \
		undef = subprocess.check_output(["nm", "-u", "$(BUILD)/sep-module"], text=True).splitlines(); \
		missing = sorted(s for s in undef if s not in exports); \
		print(f"Checked {len(undef)} external symbols against $(PONGO_DIR)/src/dynamic/modload.c"); \
		sys.exit("Missing PongoOS exports: " + ", ".join(missing)) if missing else print("All external symbols resolved.")'
