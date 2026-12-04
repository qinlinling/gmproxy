.DEFAULT_GOAL := help

.PHONY: help gateway admin auditverify mock test test-mock demo verify release docker-mock clean-runtime

ifeq ($(OS),Windows_NT)
BUILD_SCRIPT := powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/build.ps1
TEST_SCRIPT := powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/test.ps1
RUN_SCRIPT := powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/run.ps1
VERIFY_SCRIPT := powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/verify.ps1
else
BUILD_SCRIPT := bash deploy/wsl2-build.sh
TEST_SCRIPT := bash deploy/wsl2-test.sh
RUN_SCRIPT := bash deploy/wsl2-demo.sh
VERIFY_SCRIPT := bash deploy/wsl2-test.sh && bash deploy/wsl2-demo.sh
endif

help:
	@echo "gateway       Build cmd/gateway against native Tongsuo"
	@echo "admin         Build cmd/admin against native Tongsuo"
	@echo "auditverify   Build the offline audit verifier"
	@echo "mock          Build deterministic mock upstream for port 9001"
	@echo "test          Run full Go tests and vet against native Tongsuo"
	@echo "test-mock     Run cmd/mockllm tests only"
	@echo "demo          Run a labeled MOCK smoke demo and clean up"
	@echo "verify        Run Go tests, vet and mock smoke on Linux"
	@echo "release       Build the Linux amd64 runtime bundle"
	@echo "docker-mock   Build the optional Docker mock image"
	@echo "clean-runtime Remove only generated runtime PID files"

gateway:
	$(BUILD_SCRIPT) gateway

admin:
	$(BUILD_SCRIPT) admin

auditverify:
	$(BUILD_SCRIPT) auditverify

mock:
	$(BUILD_SCRIPT) mock

test:
	$(TEST_SCRIPT)

test-mock:
	go test ./cmd/mockllm

demo:
	$(RUN_SCRIPT)

verify:
	$(VERIFY_SCRIPT)

release:
	bash deploy/package-linux.sh

docker-mock:
	docker build --target runtime -t gmproxy-mockllm:local .

clean-runtime:
ifeq ($(OS),Windows_NT)
	powershell.exe -NoProfile -Command "Get-ChildItem -LiteralPath runtime -Filter *.pid -ErrorAction SilentlyContinue | Remove-Item -Force"
else
	rm -f runtime/*.pid
endif