# Makefile for C_RSA_EAS
# Wraps CMake commands for easy building

BUILD_DIR = build
CONFIG = Release

# Default target
.PHONY: all
all: build

# Auto-detect vcpkg root if not specified
ifeq ($(VCPKG_ROOT),)
    ifneq ($(wildcard C:/vcpkg/scripts/buildsystems/vcpkg.cmake),)
        VCPKG_ROOT = C:/vcpkg
    else ifneq ($(wildcard D:/vcpkg/scripts/buildsystems/vcpkg.cmake),)
        VCPKG_ROOT = D:/vcpkg
    endif
endif

# Configure CMake (Generate build files)
.PHONY: configure
configure:
ifdef VCPKG_ROOT
	@echo "Using vcpkg at: $(VCPKG_ROOT)"
	@powershell -NoProfile -ExecutionPolicy Bypass -Command "if (!(Test-Path '$(VCPKG_ROOT)\installed\x64-windows\include\openssl')) { Write-Host 'Installing openssl:x64-windows via vcpkg...'; if (Test-Path '$(VCPKG_ROOT)\vcpkg.exe') { & '$(VCPKG_ROOT)\vcpkg.exe' install openssl:x64-windows } else { Write-Host 'vcpkg.exe not found at $(VCPKG_ROOT). Skipping install.' } }"
	cmake -B $(BUILD_DIR) -S . -DCMAKE_TOOLCHAIN_FILE=$(VCPKG_ROOT)/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows -DOPENSSL_ROOT_DIR=$(VCPKG_ROOT)/installed/x64-windows
else
	@echo "Warning: VCPKG_ROOT not found. Trying standard CMake configuration..."
	@echo "If build fails, try: make VCPKG_ROOT=C:/path/to/vcpkg"
	cmake -B $(BUILD_DIR) -S .
endif

# Build the project
.PHONY: build
build: configure
	cmake --build $(BUILD_DIR) --config $(CONFIG)

# Clean build artifacts
.PHONY: clean
clean:
	cmake --build $(BUILD_DIR) --target clean

# Run Encryptor (Console)
.PHONY: run-encryptor
run-encryptor:
	@echo "Running Encryptor..."
	@cmd /c "cd /d $(BUILD_DIR)\$(CONFIG) && encryptor.exe $(if $(strip $(FOLDER)),"\"$(FOLDER)\"",)"

# Run Decryptor (GUI)
.PHONY: run-decryptor
run-decryptor:
	@echo "Running Decryptor..."
	@cmd /c "cd /d $(BUILD_DIR)\$(CONFIG) && start "" decryptor.exe"

# Helper to completely remove build directory (Windows specific)
.PHONY: distclean
distclean:
	@if exist $(BUILD_DIR) rd /s /q $(BUILD_DIR)
