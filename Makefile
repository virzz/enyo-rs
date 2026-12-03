RUSTTAGS = aarch64-apple-darwin \
	aarch64-unknown-linux-musl \
	x86_64-unknown-linux-musl

# build 循环使用的目标名，与实际存在的 build-* 目标保持一致
BUILD_TARGETS = linux-x86_64 linux-aarch64 darwin-aarch64

# macOS 上交叉编译 OpenSSL 依赖需要 Homebrew 路径，其他平台交由构建脚本自行探测
ifeq ($(shell uname -s),Darwin)
OPENSSL_DIR ?= /opt/homebrew/
endif
OPENSSL_ENV = $(if $(strip $(OPENSSL_DIR)),OPENSSL_DIR=$(OPENSSL_DIR))

.PHONY: local-install pre-build build $(addprefix build-,$(BUILD_TARGETS))

local-install:
	cargo install --bin enyo --path . --locked

pre-build:
	@echo "Installing Rust Targets"
	@rustup target add $(RUSTTAGS)

build-linux-x86_64:
	@echo "Building Linux x86_64"
	$(OPENSSL_ENV) cargo build --release --target x86_64-unknown-linux-musl
build-linux-aarch64:
	@echo "Building Linux aarch64"
	$(OPENSSL_ENV) cargo build --release --target aarch64-unknown-linux-musl
build-darwin-aarch64:
	@echo "Building Darwin aarch64"
	$(OPENSSL_ENV) cargo build --release --target aarch64-apple-darwin

build: pre-build
	@echo "Building Enyo Project"
	@for target in $(BUILD_TARGETS); do \
		$(MAKE) build-$$target || exit 1; \
	done
