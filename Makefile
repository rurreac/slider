################
# Build Slider #
################

include mk/common.mk

.PHONY: all basic basic-arm64 sliderd slider-ctl daemons sliderd-all slider-ctl-all testenv-up testenv-down testenv-info github-release dry-release

# Default target
all: clean $(BUILD_DIR) $(PLATFORMS) sliderd-all slider-ctl-all

# Build for common platforms for quick testing
basic: $(BUILD_DIR) macos-amd64 linux-amd64 windows-x86

# Build for arm64 platforms for quick testing
basic-arm64: $(BUILD_DIR) macos-arm64 linux-arm64 windows-arm64

# Cross-compile platform matrices
$(eval $(call BINARY_TARGETS,slider,,main.go))
$(eval $(call BINARY_TARGETS,sliderd,-sliderd,./sliderd/cmd))
$(eval $(call BINARY_TARGETS,slider-ctl,-slider-ctl,./slider-ctl/cmd))

sliderd-all: $(BUILD_DIR) $(addsuffix -sliderd,$(PLATFORMS))
slider-ctl-all: $(BUILD_DIR) $(addsuffix -slider-ctl,$(PLATFORMS))

# Companion daemon & CLI (current host)
sliderd: | $(BUILD_DIR)
	@echo "Building sliderd..."
	go build $(GO_FLAGS) -o $(BUILD_DIR)/sliderd ./sliderd/cmd

slider-ctl: | $(BUILD_DIR)
	@echo "Building slider-ctl..."
	go build $(GO_FLAGS) -o $(BUILD_DIR)/slider-ctl ./slider-ctl/cmd

daemons: sliderd slider-ctl

# Local Docker Compose test lab
testenv-up:
	docker compose -f testenv/docker-compose.yml up --build -d

testenv-down:
	docker compose -f testenv/docker-compose.yml down

testenv-info:
	./testenv/info.py

# GitHub Release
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
dry-release:
	@echo "Running Dry Run Release (Snapshot)..."
	export GOVERSION=$(shell go version | awk '{print $$3}') && goreleaser release --clean --config .github/goreleaser.yml --skip=publish --snapshot
