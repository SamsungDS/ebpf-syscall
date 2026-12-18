CC = gcc
PYTHON ?= python3
ARCH = $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

prefix      ?= /usr/local
exec_prefix ?= $(prefix)
bindir      ?= $(exec_prefix)/bin
libexecdir  ?= $(exec_prefix)/libexec
datarootdir ?= $(prefix)/share
mandir      ?= $(datarootdir)/man
INSTALL     ?= install

BUILD_DIR   ?= build

# Use system libbpf if available (libbpf-dev >= 1.0), else fall back to
# building from source in ./libbpf/
LIBBPF_SYSTEM := $(shell pkg-config --exists libbpf 2>/dev/null && echo yes || echo no)

ifeq ($(LIBBPF_SYSTEM),yes)
  INCLUDES  = $(shell pkg-config --cflags libbpf) -I. -I$(BUILD_DIR)
  LIBS_DIR  =
  LIBS      = $(shell pkg-config --libs libbpf) -lelf -lz
  BPFTOOL   = $(shell command -v bpftool || command -v /usr/sbin/bpftool)
else
  LIBBPF_DIR     = ./libbpf
  LIBBPF_HDR_DIR = $(LIBBPF_DIR)/install_headers/usr/include
  INCLUDES       = -I$(LIBBPF_HDR_DIR) -I$(LIBBPF_DIR)/src -I. -I$(BUILD_DIR)
  LIBS_DIR       = -L$(LIBBPF_DIR)/src
  LIBS           = -lbpf -lelf -lz
  BPFTOOL        = $(shell command -v bpftool || command -v /usr/sbin/bpftool)
endif

# Compiler flags
CFLAGS = -g -O2 -Wall -Wextra
CFLAGS += -I/usr/include/cjson
# The capture header names the tool commit so a record can be traced to
# the code that wrote it.
EBPF_SYSCALL_COMMIT := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
CFLAGS += -DEBPF_SYSCALL_COMMIT=\"$(EBPF_SYSCALL_COMMIT)\"
BPF_CFLAGS = -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)
CLANG      = clang

# Targets
MON_HLA_TARGET = hla_monitor
MON_SYSCALL_TARGET = syscall_monitor
MON_MMAP_TARGET  = mmap_readamp
MON_IOU_TARGET  = iouring_monitor
MON_NVME_TARGET  = nvme_uring_cmd_monitor
MON_NVMETP_TARGET  = nvme_tp_monitor
NVMETP_BPF_OBJ = $(BUILD_DIR)/nvme_tp_monitor.bpf.o
REPLAYER_TARGET = syscall_replayer

.PHONY: all clean setup kvio kvio-ir kvio-ir-offline kvio-ir-test \
	kvio-ir-kani kvio-test kvio-offline install install-tools install-kvio \
	install-kvio-offline install-kvio-man install-man install-tool-man \
	$(MON_HLA_TARGET)

all: setup $(MON_HLA_TARGET) $(MON_SYSCALL_TARGET) $(MON_MMAP_TARGET) $(MON_IOU_TARGET) $(MON_NVME_TARGET) $(MON_NVMETP_TARGET) $(REPLAYER_TARGET)

setup:
ifeq ($(LIBBPF_SYSTEM),yes)
	@echo "Using system libbpf ($(shell pkg-config --modversion libbpf))"
else
	@echo "Setting up libbpf from source..."
	@if [ ! -d "$(LIBBPF_DIR)" ]; then \
		git clone --depth 1 https://github.com/libbpf/libbpf.git $(LIBBPF_DIR); \
	fi
	@$(MAKE) -C $(LIBBPF_DIR)/src
	@if [ ! -f "$(LIBBPF_HDR_DIR)/bpf/bpf_helpers.h" ]; then \
		echo "Installing libbpf headers into $(LIBBPF_HDR_DIR)..."; \
		$(MAKE) -C $(LIBBPF_DIR)/src install_headers DESTDIR=../install_headers prefix=/usr; \
	fi
endif

$(BUILD_DIR)/libstorage_overlay_marker.so: $(BUILD_DIR)
	BUILD_DIR=../$(BUILD_DIR) $(MAKE) -C marker

$(BUILD_DIR):
	mkdir -p $@

# Header file dependency management
-include $(wildcard $(BUILD_DIR)/*.d)

$(BUILD_DIR)/$(MON_HLA_TARGET).o     : | setup $(BUILD_DIR)/$(MON_HLA_TARGET).skel.h
$(BUILD_DIR)/$(MON_SYSCALL_TARGET).o : | setup $(BUILD_DIR)/$(MON_SYSCALL_TARGET).skel.h
$(BUILD_DIR)/$(MON_MMAP_TARGET).o    : | setup $(BUILD_DIR)/$(MON_MMAP_TARGET).skel.h
$(BUILD_DIR)/$(MON_IOU_TARGET).o     : | setup $(BUILD_DIR)/$(MON_IOU_TARGET).skel.h
$(BUILD_DIR)/$(MON_NVME_TARGET).o    : | setup $(BUILD_DIR)/$(MON_NVME_TARGET).skel.h
$(BUILD_DIR)/$(MON_NVMETP_TARGET).o  : | setup $(BUILD_DIR)/$(MON_NVMETP_TARGET).skel.h

$(BUILD_DIR)/%.o: %.c | setup $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -MMD -MF $(@:.o=.d) -c $< -o $@	
	
$(BUILD_DIR)/%.skel.h: $(BUILD_DIR)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(MON_HLA_TARGET) : $(BUILD_DIR) $(BUILD_DIR)/$(MON_HLA_TARGET)	
$(BUILD_DIR)/$(MON_HLA_TARGET)    : $(BUILD_DIR)/$(MON_HLA_TARGET).o | $(BUILD_DIR)/libstorage_overlay_marker.so
$(MON_SYSCALL_TARGET): $(BUILD_DIR)/$(MON_SYSCALL_TARGET).o
$(MON_MMAP_TARGET)   : $(BUILD_DIR)/$(MON_MMAP_TARGET).o
$(MON_IOU_TARGET)    : $(BUILD_DIR)/$(MON_IOU_TARGET).o
$(MON_NVME_TARGET)   : $(BUILD_DIR)/$(MON_NVME_TARGET).o
$(MON_NVMETP_TARGET) : $(BUILD_DIR)/$(MON_NVMETP_TARGET).o

$(BUILD_DIR)/$(MON_HLA_TARGET) $(MON_SYSCALL_TARGET) $(MON_MMAP_TARGET) $(MON_IOU_TARGET) $(MON_NVME_TARGET) $(MON_NVMETP_TARGET):
	$(CC) $(CFLAGS) $(INCLUDES) $^ $(LIBS_DIR) $(LIBS) -o $@

$(REPLAYER_TARGET): syscall_replayer.c
	$(CC) $(CFLAGS) $< -lcjson -o $@

# nvme_core is commonly modular, so its command types are normally absent
# from vmlinux.h. Mainline configurations can build it in; avoid declaring
# those types twice when the running kernel BTF already contains them.
NVMETP_VMLINUX_HAS_NVME_TYPES := $(shell \
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null | \
	grep -q '^struct nvme_command {' && echo 1)
NVMETP_BPF_CFLAGS = $(BPF_CFLAGS)
ifeq ($(NVMETP_VMLINUX_HAS_NVME_TYPES),1)
NVMETP_BPF_CFLAGS += -DNVMETP_VMLINUX_HAS_NVME_TYPES
endif

# nvme_core is commonly modular, so its command types are normally absent
# from vmlinux.h. Mainline configurations can build it in; avoid declaring
# those types twice when the running kernel BTF already contains them.
VMLINUX_HAS_NVME_TYPES := $(shell \
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null | \
	grep -q '^struct nvme_command {' && echo 1)
ifeq ($(VMLINUX_HAS_NVME_TYPES),1)
BPF_CFLAGS += -DVMLINUX_HAS_NVME_TYPES
endif

VMLINUX_HAS_PG_HEAD := $(shell \
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null | \
	grep -q -B2 -A2 'PG_head' && echo 1)
ifeq ($(VMLINUX_HAS_PG_HEAD),1)
BPF_CFLAGS += -DVMLINUX_HAS_PG_HEAD
endif

$(NVMETP_BPF_OBJ): nvme_tp_monitor.bpf.c vmlinux.h
	$(CLANG) $(NVMETP_BPF_CFLAGS) $(INCLUDES) -c nvme_tp_monitor.bpf.c -o $@
$(BUILD_DIR)/%.bpf.o: %.bpf.c | setup $(BUILD_DIR) vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -MMD -MF $(@:.o=.d) $(INCLUDES) -c $< -o $@

# NVMe passthrough workload generator (firing test for the monitor's
# completion probe on hosts with no LMCache stack). Needs liburing-dev;
# not part of 'all' so the monitors build without it.
nvme_uring_cmd_smoke: nvme_uring_cmd_smoke.c
	$(CC) $(CFLAGS) $< -luring -o $@

nvme_kv_smoke: nvme_kv_smoke.c
	$(CC) $(CFLAGS) $< -luring -o $@

# kvio -- KV-cache storage IO tool (project/drive/record/attribute/replay).
# Its engine-driving commands run LMCache's real raw_block engine, vendored
# under tools/kvio/vendor (refresh: tools/kvio/sync-lmcache.sh). The engine's
# data path is a Rust pyo3 extension module; this builds it in-tree and drops
# a ./kvio entry point. Needs cargo (rustup) + python3; not part of 'all' so
# the monitors build without a Rust toolchain. See tools/kvio/README.md.
KVIO_DIR   = tools/kvio
KVIO_CRATE = $(KVIO_DIR)/vendor/lmcache/rust/raw_block
KVIO_SO    = $(KVIO_DIR)/build/lmcache_rust_raw_block_io.so
KVIO_IR_CRATE = $(KVIO_DIR)/rust/kvio-ir
KVIO_IR_BIN   = $(KVIO_DIR)/build/kvio-ir
KVIO_NATIVE_SO = $(firstword $(wildcard \
	$(KVIO_DIR)/vendor/lmcache/lmcache/lmcache_native*.so))
KVIO_TRACER = $(MON_NVMETP_TARGET)
KVIO_OFFLINE_PY = $(KVIO_DIR)/__init__.py $(KVIO_DIR)/intent.py \
	$(KVIO_DIR)/release.py
KVIO_OFFLINE_REPLAY_PY = examples/replay/capture_format.py \
	examples/replay/mk_dev_iolog.py examples/replay/compare_streams.py
KVIO_OFFLINE_DOCS = $(KVIO_DIR)/NOTICE $(KVIO_DIR)/README.md \
	$(KVIO_DIR)/PRIVACY.md $(KVIO_DIR)/TODO.md \
	$(KVIO_DIR)/OFFLINE-PROVENANCE.md \
	$(KVIO_DIR)/bank-local-result.example.json \
	$(KVIO_DIR)/offline-capture-v1.example.jsonl

INSTALL_PROGRAMS = $(MON_HLA_TARGET) $(MON_SYSCALL_TARGET) $(REPLAYER_TARGET) $(MON_MMAP_TARGET) \
	$(MON_IOU_TARGET) $(MON_NVME_TARGET) $(MON_NVMETP_TARGET)
KVIO_INSTALL_ROOT = $(libexecdir)/ebpf-syscall
MANPAGES = $(wildcard man/*.1)
TOOL_MANPAGES = $(filter-out man/kvio.1,$(MANPAGES))

kvio: kvio-ir
	@command -v cargo >/dev/null 2>&1 || { \
		echo "ERROR: cargo not found -- kvio's engine is a Rust pyo3 module."; \
		echo "Install rust (https://rustup.rs) and re-run 'make kvio'."; \
		exit 1; }
	@test -f $(KVIO_CRATE)/Cargo.toml || { \
		echo "ERROR: vendored engine missing -- run $(KVIO_DIR)/sync-lmcache.sh"; \
		exit 1; }
	CARGO_TARGET_DIR=$(KVIO_CRATE)/target PYO3_PYTHON=$(PYTHON) \
		cargo build --release --manifest-path $(KVIO_CRATE)/Cargo.toml
	@mkdir -p $(KVIO_DIR)/build
	cp $(KVIO_CRATE)/target/release/liblmcache_rust_raw_block_io.so $(KVIO_SO)
	$(PYTHON) $(KVIO_DIR)/build_native.py
	@ln -sf $(KVIO_DIR)/kvio kvio
	@echo "kvio built: ./kvio -- try './kvio doctor' then './kvio --help'"

kvio-ir:
	@command -v cargo >/dev/null 2>&1 || { \
		echo "ERROR: cargo not found -- kvio-ir is a Rust crate."; \
		exit 1; }
	cargo build --release --locked --manifest-path $(KVIO_IR_CRATE)/Cargo.toml
	@mkdir -p $(KVIO_DIR)/build
	cp $(KVIO_IR_CRATE)/target/release/kvio-ir $(KVIO_IR_BIN)
	@ln -sf $(KVIO_DIR)/kvio kvio
	@echo "kvio fio verifier built: $(KVIO_IR_BIN)"

kvio-ir-offline:
	@command -v cargo >/dev/null 2>&1 || { \
		echo "ERROR: cargo not found -- kvio-ir is a Rust crate."; \
		exit 1; \
	}
	cargo build --offline --release --locked --manifest-path $(KVIO_IR_CRATE)/Cargo.toml
	@mkdir -p $(KVIO_DIR)/build
	cp $(KVIO_IR_CRATE)/target/release/kvio-ir $(KVIO_IR_BIN)
	@ln -sf $(KVIO_DIR)/kvio kvio
	@echo "kvio fio verifier built without network access: $(KVIO_IR_BIN)"

kvio-offline: kvio-ir-offline $(KVIO_TRACER)
	@ln -sf $(KVIO_DIR)/kvio kvio
	@echo "kvio offline tools built: ./kvio -- try './kvio doctor'"

kvio-ir-test:
	cargo fmt --check --manifest-path $(KVIO_IR_CRATE)/Cargo.toml
	cargo clippy --locked --all-targets --manifest-path $(KVIO_IR_CRATE)/Cargo.toml -- -D warnings
	cargo test --locked --manifest-path $(KVIO_IR_CRATE)/Cargo.toml

kvio-ir-kani:
	@command -v cargo-kani >/dev/null 2>&1 || { \
		echo "ERROR: cargo-kani not found; install and set it up first."; \
		echo "See https://model-checking.github.io/kani/install-guide.html"; \
		exit 1; }
	cargo kani --output-format=terse --manifest-path $(KVIO_IR_CRATE)/Cargo.toml

kvio-test: kvio-ir kvio-ir-test
	@$(PYTHON) -m py_compile tools/kvio/*.py
	@$(PYTHON) -m unittest discover -s tests -p 'test_kvio*.py' -v

# Capture a small file workload and replay it; attaches BPF programs,
# so it runs as root.
syscall-test: $(TARGET) $(REPLAYER_TARGET)
	sudo $(PYTHON) -m unittest tests.test_syscall_capture_replay -v

# kvio resolves its helpers relative to its launcher. Keep that source-like
# layout under libexec and expose only the launcher through bindir.
install: install-tools install-kvio install-tool-man

install-tools:
	@for program in $(INSTALL_PROGRAMS); do \
		test -x "$$program" || { \
			echo "ERROR: $$program is not built; run 'make all' first."; \
			exit 1; \
		}; \
	done
	$(INSTALL) -d "$(DESTDIR)$(bindir)"
	@for program in $(INSTALL_PROGRAMS); do \
		$(INSTALL) -m 755 "$$program" \
			"$(DESTDIR)$(bindir)/$$(basename "$$program")"; \
	done

install-kvio: install-kvio-man
	@test -x "$(KVIO_DIR)/kvio" || { \
		echo "ERROR: kvio launcher is missing."; exit 1; \
	}
	@test -f "$(KVIO_SO)" || { \
		echo "ERROR: $(KVIO_SO) is missing; run 'make kvio' first."; \
		exit 1; \
	}
	@test -x "$(KVIO_IR_BIN)" || { \
		echo "ERROR: $(KVIO_IR_BIN) is missing; run 'make kvio' first."; \
		exit 1; \
	}
	@test -n "$(KVIO_NATIVE_SO)" -a -f "$(KVIO_NATIVE_SO)" || { \
		echo "ERROR: LMCache native module is missing; run 'make kvio' first."; \
		exit 1; \
	}
	@test -x "$(KVIO_TRACER)" || { \
		echo "ERROR: $(MON_NVMETP_TARGET) is not built; run 'make all' first."; \
		exit 1; \
	}
	$(INSTALL) -d "$(DESTDIR)$(bindir)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/build" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/vendor/lmcache" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/lmcache" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/replay"
	$(INSTALL) -m 755 "$(KVIO_DIR)/kvio" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/kvio"
	$(INSTALL) -m 644 tools/__init__.py \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/__init__.py"
	@for file in $(wildcard $(KVIO_DIR)/*.py); do \
		$(INSTALL) -m 644 "$$file" \
			"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/$$(basename "$$file")"; \
	done
	@for file in $(KVIO_DIR)/modelconfig.json \
		$(KVIO_DIR)/workload_catalog.json $(KVIO_DIR)/NOTICE \
		$(KVIO_DIR)/README.md $(KVIO_DIR)/PRIVACY.md \
		$(KVIO_DIR)/TODO.md $(KVIO_DIR)/OFFLINE-PROVENANCE.md \
		$(KVIO_DIR)/bank-local-result.example.json \
		$(KVIO_DIR)/offline-capture-v1.example.jsonl; do \
		$(INSTALL) -m 644 "$$file" \
			"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/$$(basename "$$file")"; \
	done
	@for file in examples/lmcache/*.py; do \
		$(INSTALL) -m 644 "$$file" \
			"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/lmcache/$$(basename "$$file")"; \
	done
	@for file in examples/replay/*.py; do \
		$(INSTALL) -m 644 "$$file" \
			"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/replay/$$(basename "$$file")"; \
	done
	$(INSTALL) -m 644 examples/replay/README.md \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/replay/README.md"
	@cd "$(KVIO_DIR)/vendor/lmcache" && \
		find lmcache -type d -print | while IFS= read -r dir; do \
			$(INSTALL) -d \
				"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/vendor/lmcache/$$dir"; \
		done && \
		find lmcache -type f -name '*.py' -print | while IFS= read -r file; do \
			$(INSTALL) -m 644 "$$file" \
				"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/vendor/lmcache/$$file"; \
		done
	$(INSTALL) -m 644 "$(KVIO_DIR)/vendor/lmcache/LICENSE" \
		"$(KVIO_DIR)/vendor/lmcache/PROVENANCE.md" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/vendor/lmcache/"
	$(INSTALL) -m 755 "$(KVIO_SO)" "$(KVIO_IR_BIN)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/build/"
	$(INSTALL) -m 755 "$(KVIO_NATIVE_SO)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/vendor/lmcache/lmcache/"
	$(INSTALL) -m 755 "$(KVIO_TRACER)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/$(MON_NVMETP_TARGET)"
	ln -sfn "$(KVIO_INSTALL_ROOT)/tools/kvio/kvio" \
		"$(DESTDIR)$(bindir)/kvio"

# Install one kvio entry point with only the payload-free capture, fio
# translation, independent verifier, comparison, and bounded-result paths.
# This package deliberately excludes LMCache, PyTorch, model data, and all
# engine-driving commands.
install-kvio-offline: install-kvio-man
	@test ! -e "$(DESTDIR)$(KVIO_INSTALL_ROOT)" || { \
		echo "ERROR: offline package root exists; use an empty staging root."; \
		exit 1; \
	}
	@test -x "$(KVIO_DIR)/kvio" || { \
		echo "ERROR: kvio launcher is missing."; exit 1; \
	}
	@test -x "$(KVIO_IR_BIN)" || { \
		echo "ERROR: $(KVIO_IR_BIN) is missing; run 'make kvio-ir' first."; \
		exit 1; \
	}
	@test -x "$(KVIO_TRACER)" || { \
		echo "ERROR: $(MON_NVMETP_TARGET) is not built; run 'make all' first."; \
		exit 1; \
	}
	$(INSTALL) -d "$(DESTDIR)$(bindir)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/build" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/replay"
	$(INSTALL) -m 755 "$(KVIO_DIR)/kvio" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/kvio"
	$(INSTALL) -m 644 tools/__init__.py \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/__init__.py"
	$(INSTALL) -m 644 $(KVIO_OFFLINE_PY) \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/"
	$(INSTALL) -m 644 $(KVIO_OFFLINE_REPLAY_PY) \
		examples/replay/README.md \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/examples/replay/"
	$(INSTALL) -m 644 $(KVIO_OFFLINE_DOCS) LICENSE \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/"
	$(INSTALL) -m 755 "$(KVIO_IR_BIN)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/tools/kvio/build/kvio-ir"
	$(INSTALL) -m 755 "$(KVIO_TRACER)" \
		"$(DESTDIR)$(KVIO_INSTALL_ROOT)/$(MON_NVMETP_TARGET)"
	ln -sfn "$(KVIO_INSTALL_ROOT)/tools/kvio/kvio" \
		"$(DESTDIR)$(bindir)/kvio"

install-kvio-man:
	@if test -f man/kvio.1; then \
		$(INSTALL) -d "$(DESTDIR)$(mandir)/man1"; \
		$(INSTALL) -m 644 man/kvio.1 \
			"$(DESTDIR)$(mandir)/man1/kvio.1"; \
	fi

install-man: install-kvio-man install-tool-man

install-tool-man:
	@if test -n "$(TOOL_MANPAGES)"; then \
		$(INSTALL) -d "$(DESTDIR)$(mandir)/man1"; \
		for page in $(TOOL_MANPAGES); do \
			$(INSTALL) -m 644 "$$page" \
				"$(DESTDIR)$(mandir)/man1/$$(basename "$$page")"; \
		done; \
	fi

vmlinux.h:
	@echo "Generating vmlinux.h from running kernel..."
	@if [ -n "$(BPFTOOL)" ] && [ -x "$(BPFTOOL)" ]; then \
		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h; \
	else \
		echo "ERROR: bpftool not found (tried BPFTOOL=$(BPFTOOL))"; \
		exit 1; \
	fi

install-deps:
	@echo "Installing dependencies..."
	@if command -v apt-get >/dev/null 2>&1; then \
		sudo apt-get update; \
		sudo apt-get install -y clang llvm libelf-dev libz-dev linux-tools-common linux-tools-generic build-essential git libcjson-dev; \
	elif command -v yum >/dev/null 2>&1; then \
		sudo yum install -y clang llvm elfutils-libelf-devel zlib-devel bpftool kernel-devel git make cjson-devel; \
	elif command -v dnf >/dev/null 2>&1; then \
		sudo dnf install -y clang llvm elfutils-libelf-devel zlib-devel bpftool kernel-devel git make cjson-devel; \
	else \
		echo "Please install dependencies manually:"; \
		echo "- clang, llvm"; \
		echo "- libelf-dev, zlib-dev"; \
		echo "- linux-tools (for bpftool)"; \
		echo "- kernel headers"; \
		echo "- libcjson-dev"; \
	fi

clean:
	rm -rf $(BUILD_DIR)
	rm -f vmlinux.h 
	rm -f $(MON_SYSCALL_TARGET) $(MON_HLA_TARGET) $(MON_MMAP_TARGET) $(MON_IOU_TARGET) $(MON_NVME_TARGET) $(MON_NVMETP_TARGET) $(REPLAYER_TARGET) nvme_uring_cmd_smoke nvme_kv_smoke
	rm -f kvio
	rm -rf $(KVIO_DIR)/build $(KVIO_CRATE)/target $(KVIO_IR_CRATE)/target
	rm -f $(KVIO_DIR)/vendor/lmcache/lmcache/lmcache_native*.so
	rm -rf $(LIBBPF_DIR)

help:
	@echo "Available targets:"
	@echo "  all          - Build the complete project"
	@echo "  kvio         - Build the kvio tool (vendored Rust engine; needs cargo)"
	@echo "  kvio-offline - Build capture, fio, verifier, and result tools only"
	@echo "  kvio-ir      - Build the Rust fio translation verifier"
	@echo "  kvio-ir-offline - Build the verifier with Cargo network disabled"
	@echo "  kvio-ir-test - Format, lint, and test the Rust verifier"
	@echo "  kvio-ir-kani - Run bounded Kani proofs for the Rust verifier"
	@echo "  install      - Install built tools, kvio, and manual pages"
	@echo "  install-kvio - Install kvio and its manual page"
	@echo "  install-kvio-offline - Install kvio without LMCache or PyTorch"
	@echo "  install-man  - Install all available manual pages"
	@echo "  install-deps - Install system dependencies"
	@echo "  setup        - Setup libbpf and check tools"
	@echo "  kvio-test    - Run kvio unit tests"
	@echo "  clean        - Clean build artifacts"
	@echo "  help         - Show this help message"
	@echo ""
	@echo "Usage:"
	@echo "  make install-deps      # First time setup"
	@echo "  make all               # Build both tools"
	@echo "  sudo ./syscall_monitor # Run the syscall monitor"
	@echo "  ./syscall_replayer     # Parse JSON syscall logs"
