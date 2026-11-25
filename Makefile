################
# Build Slider #
################

# Set variables
BUILD_DIR := build

# UPX better compression by default
UPX_BRUTE ?= no

# Check if UPX is installed
UPX_CHECK := $(shell which upx 2>/dev/null)
ifdef UPX_CHECK
	UPX_AVAILABLE := yes
	# Strong compression if set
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

# Get OS information for platform-specific settings
UNAME_S := $(shell uname -s)

# Ensure build directory exists
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Default target
.PHONY: all
all: clean $(BUILD_DIR) macos-arm64 macos-amd64 windows-x86 windows-amd64 windows-arm64 linux-x86 linux-amd64 linux-arm64 sliderd-all slider-ctl-all

# Build for common platforms for quick testing
.PHONY: basic
basic: $(BUILD_DIR) macos-amd64 linux-amd64 windows-x86

# Build for arm64 platforms for quick testing
.PHONY: basic-arm64
basic-arm64: $(BUILD_DIR) macos-arm64 linux-arm64 windows-arm64

# Clean build directory
.PHONY: clean
clean:
	rm -rf $(BUILD_DIR)/*

# List all builds with their sizes
.PHONY: list
list:
	@echo "Available builds:"
	@ls -lh $(BUILD_DIR) | grep -v total

# macOS (arm64)
.PHONY: macos-arm64
macos-arm64:
	@echo "Building for macOS (arm64)..."
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-darwin-arm64 main.go
	$(warning WARNING: UPX compression is not supported for macOS binaries.)

# macOS (amd64)
.PHONY: macos-amd64
macos-amd64:
	@echo "Building for macOS (amd64)..."
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-darwin-amd64 main.go
	$(warning WARNING: UPX compression is not supported for macOS binaries.)

# Windows (x86)
.PHONY: windows-x86
windows-x86:
	@echo "Building for Windows (x86)..."
	GOOS=windows GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-windows-x86.exe main.go
ifeq ($(UPX_AVAILABLE),yes)
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(BUILD_DIR)/slider-windows-x86.exe || echo "UPX compression failed, using uncompressed binary"
endif

# Windows (amd64)
.PHONY: windows-amd64
windows-amd64:
	@echo "Building for Windows (amd64)..."
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-windows-amd64.exe main.go
ifeq ($(UPX_AVAILABLE),yes)
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(BUILD_DIR)/slider-windows-amd64.exe || echo "UPX compression failed, using uncompressed binary"
endif

# Windows (arm64)
.PHONY: windows-arm64
windows-arm64:
	@echo "Building for Windows (arm64)..."
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-windows-arm64.exe main.go
	@echo "Note: UPX doesn't fully support Windows ARM64 binaries yet"

# Linux (x86)
.PHONY: linux-x86
linux-x86:
	@echo "Building for Linux (x86)..."
	GOOS=linux GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-linux-x86 main.go
ifeq ($(UPX_AVAILABLE),yes)
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(BUILD_DIR)/slider-linux-x86 || echo "UPX compression failed, using uncompressed binary"
endif

# Linux (amd64)
.PHONY: linux-amd64
linux-amd64:
	@echo "Building for Linux (amd64)..."
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-linux-amd64 main.go
ifeq ($(UPX_AVAILABLE),yes)
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(BUILD_DIR)/slider-linux-amd64 || echo "UPX compression failed, using uncompressed binary"
endif

# Linux (arm64)
.PHONY: linux-arm64
linux-arm64:
	@echo "Building for Linux (arm64)..."
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-linux-arm64 main.go
ifeq ($(UPX_AVAILABLE),yes)
	@echo "Compressing with UPX..."
	$(UPX_CMD) $(BUILD_DIR)/slider-linux-arm64 || echo "UPX compression failed, using uncompressed binary"
endif

# Companion daemon & CLI (current host)
.PHONY: sliderd slider-ctl daemons testenv-up testenv-down
sliderd: $(BUILD_DIR)
	@echo "Building sliderd..."
	go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd ./sliderd/cmd

slider-ctl: $(BUILD_DIR)
	@echo "Building slider-ctl..."
	go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl ./slider-ctl/cmd

daemons: sliderd slider-ctl

testenv-up:
	cd testenv && docker compose up --build -d

testenv-down:
	cd testenv && docker compose down

# Cross-compile sliderd
.PHONY: sliderd-all macos-arm64-sliderd macos-amd64-sliderd windows-x86-sliderd windows-amd64-sliderd windows-arm64-sliderd linux-x86-sliderd linux-amd64-sliderd linux-arm64-sliderd
sliderd-all: $(BUILD_DIR) macos-arm64-sliderd macos-amd64-sliderd windows-x86-sliderd windows-amd64-sliderd windows-arm64-sliderd linux-x86-sliderd linux-amd64-sliderd linux-arm64-sliderd

macos-arm64-sliderd:
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-darwin-arm64 ./sliderd/cmd

macos-amd64-sliderd:
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-darwin-amd64 ./sliderd/cmd

windows-x86-sliderd:
	GOOS=windows GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-windows-x86.exe ./sliderd/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/sliderd-windows-x86.exe || echo "UPX compression failed, using uncompressed binary"
endif

windows-amd64-sliderd:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-windows-amd64.exe ./sliderd/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/sliderd-windows-amd64.exe || echo "UPX compression failed, using uncompressed binary"
endif

windows-arm64-sliderd:
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-windows-arm64.exe ./sliderd/cmd

linux-x86-sliderd:
	GOOS=linux GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-linux-x86 ./sliderd/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/sliderd-linux-x86 || echo "UPX compression failed, using uncompressed binary"
endif

linux-amd64-sliderd:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-linux-amd64 ./sliderd/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/sliderd-linux-amd64 || echo "UPX compression failed, using uncompressed binary"
endif

linux-arm64-sliderd:
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/sliderd-linux-arm64 ./sliderd/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/sliderd-linux-arm64 || echo "UPX compression failed, using uncompressed binary"
endif

# Cross-compile slider-ctl
.PHONY: slider-ctl-all macos-arm64-slider-ctl macos-amd64-slider-ctl windows-x86-slider-ctl windows-amd64-slider-ctl windows-arm64-slider-ctl linux-x86-slider-ctl linux-amd64-slider-ctl linux-arm64-slider-ctl
slider-ctl-all: $(BUILD_DIR) macos-arm64-slider-ctl macos-amd64-slider-ctl windows-x86-slider-ctl windows-amd64-slider-ctl windows-arm64-slider-ctl linux-x86-slider-ctl linux-amd64-slider-ctl linux-arm64-slider-ctl

macos-arm64-slider-ctl:
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-darwin-arm64 ./slider-ctl/cmd

macos-amd64-slider-ctl:
	GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-darwin-amd64 ./slider-ctl/cmd

windows-x86-slider-ctl:
	GOOS=windows GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-windows-x86.exe ./slider-ctl/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/slider-ctl-windows-x86.exe || echo "UPX compression failed, using uncompressed binary"
endif

windows-amd64-slider-ctl:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-windows-amd64.exe ./slider-ctl/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/slider-ctl-windows-amd64.exe || echo "UPX compression failed, using uncompressed binary"
endif

windows-arm64-slider-ctl:
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-windows-arm64.exe ./slider-ctl/cmd

linux-x86-slider-ctl:
	GOOS=linux GOARCH=386 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-linux-x86 ./slider-ctl/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/slider-ctl-linux-x86 || echo "UPX compression failed, using uncompressed binary"
endif

linux-amd64-slider-ctl:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-linux-amd64 ./slider-ctl/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/slider-ctl-linux-amd64 || echo "UPX compression failed, using uncompressed binary"
endif

linux-arm64-slider-ctl:
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/slider-ctl-linux-arm64 ./slider-ctl/cmd
ifeq ($(UPX_AVAILABLE),yes)
	$(UPX_CMD) $(BUILD_DIR)/slider-ctl-linux-arm64 || echo "UPX compression failed, using uncompressed binary"
endif

# GitHub Release
.PHONY: github-release
github-release:
	@if [ -z "$(GITHUB_TOKEN)" ]; then \
		echo "Error: GITHUB_TOKEN environment variable is not set."; \
		echo "Please export your GitHub Personal Access Token:"; \
		echo "export GITHUB_TOKEN=\"your_token_here\""; \
		exit 1; \
	fi
	@echo "Running GoReleaser..."
	export GOVERSION=$(shell go version | awk '{print $$3}') && goreleaser release --clean --config .github/goreleaser.yml

# Dry Run Release (Snapshot)
.PHONY: dry-release
dry-release:
	@echo "Running Dry Run Release (Snapshot)..."
	export GOVERSION=$(shell go version | awk '{print $$3}') && goreleaser release --clean --config .github/goreleaser.yml --skip=publish --snapshot
