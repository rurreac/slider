# Shared build rules for Slider binaries.
#
# Sub-Makefiles set BIN_NAME (and optionally PKG) before including this file
# to get all standard platform targets (all, basic, basic-arm64, macos-*,
# windows-*, linux-*, clean, list).
#
# The root Makefile includes this file without BIN_NAME and invokes
# BINARY_TARGETS directly for each binary it builds.

.DEFAULT_GOAL := all

BUILD_DIR ?= build
UPX_BRUTE ?= no
PKG       ?= main.go
GO_FLAGS  := -trimpath -ldflags="-s -w"

PLATFORMS := macos-arm64 macos-amd64 windows-x86 windows-amd64 windows-arm64 linux-x86 linux-amd64 linux-arm64

UPX_CHECK := $(shell which upx 2>/dev/null)
ifdef UPX_CHECK
	UPX_AVAILABLE := yes
	ifeq ($(UPX_BRUTE), yes)
$(warning WARNING: Selected strong compression. This may take a while.)
		UPX_CMD := upx --best --lzma --brute
	else
		UPX_CMD := upx -9
	endif
else
	UPX_AVAILABLE := no
$(warning WARNING: UPX not found. Binaries will not be compressed. Install UPX for smaller binaries.)
endif

ifeq ($(UPX_AVAILABLE),yes)
define MAYBE_UPX
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(1) || echo "UPX compression failed, using uncompressed binary"
endef
else
MAYBE_UPX =
endif

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

.PHONY: clean list
clean:
	rm -rf $(BUILD_DIR)/*

list:
	@echo "Available builds:"
	@ls -lh $(BUILD_DIR) | grep -v total

# $(call BINARY_TARGETS,<bin-name>,<target-suffix>,<go-pkg>)
define BINARY_TARGETS
.PHONY: $(addsuffix $(2),$(PLATFORMS))

macos-arm64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for macOS (arm64)..."
	GOOS=darwin GOARCH=arm64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-darwin-arm64 $(3)
	@echo "WARNING: UPX compression is not supported for macOS binaries."

macos-amd64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for macOS (amd64)..."
	GOOS=darwin GOARCH=amd64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-darwin-amd64 $(3)
	@echo "WARNING: UPX compression is not supported for macOS binaries."

windows-x86$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Windows (x86)..."
	GOOS=windows GOARCH=386 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-windows-x86.exe $(3)
$(call MAYBE_UPX,$(BUILD_DIR)/$(1)-windows-x86.exe)

windows-amd64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Windows (amd64)..."
	GOOS=windows GOARCH=amd64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-windows-amd64.exe $(3)
$(call MAYBE_UPX,$(BUILD_DIR)/$(1)-windows-amd64.exe)

windows-arm64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Windows (arm64)..."
	GOOS=windows GOARCH=arm64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-windows-arm64.exe $(3)
	@echo "Note: UPX doesn't fully support Windows ARM64 binaries yet"

linux-x86$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Linux (x86)..."
	GOOS=linux GOARCH=386 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-linux-x86 $(3)
$(call MAYBE_UPX,$(BUILD_DIR)/$(1)-linux-x86)

linux-amd64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Linux (amd64)..."
	GOOS=linux GOARCH=amd64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-linux-amd64 $(3)
$(call MAYBE_UPX,$(BUILD_DIR)/$(1)-linux-amd64)

linux-arm64$(2): | $(BUILD_DIR)
	@echo "Building $(1) for Linux (arm64)..."
	GOOS=linux GOARCH=arm64 go build $(GO_FLAGS) -o $(BUILD_DIR)/$(1)-linux-arm64 $(3)
$(call MAYBE_UPX,$(BUILD_DIR)/$(1)-linux-arm64)
endef

ifdef BIN_NAME
.PHONY: all basic basic-arm64
all: clean $(BUILD_DIR) $(PLATFORMS)
basic: $(BUILD_DIR) macos-amd64 linux-amd64 windows-x86
basic-arm64: $(BUILD_DIR) macos-arm64 linux-arm64 windows-arm64
$(eval $(call BINARY_TARGETS,$(BIN_NAME),,$(PKG)))
endif
