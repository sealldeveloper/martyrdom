.PHONY: setup dev-api dev-web dev-desktop test test-api test-web test-desktop test-launcher test-crates test-techniques verify verify-inventory verify-dry-run build build-api build-web build-desktop fmt

PYTHON ?= python3

setup:
	cd apps/web && npm ci

dev-api:
	cd apps/api && cargo run

dev-web:
	cd apps/web && npm run dev

# Native desktop migration: single native window and in-process coordinator, no HTTP listener.
dev-desktop:
	cd apps/desktop && cargo run --locked

build-desktop:
	cd apps/desktop && cargo build --release --locked

# Linux with ld.lld installed. Pass the linker flag only to the desktop
# binary so switching linkers doesn't invalidate cached dependencies.
.PHONY: build-desktop-lld build-desktop-debug-lld
build-desktop-lld build-desktop-debug-lld:
	cd apps/desktop && cargo rustc --locked $(if $(filter build-desktop-lld,$@),--release) --bin martyrdom-desktop -- -C link-arg=-fuse-ld=lld

# Keep the coordinator cache shared with standard builds unless explicitly requested.
DESKTOP_PARALLEL_API ?= 0
.PHONY: build-desktop-version test-desktop-version
test-desktop-version:
	cd apps/desktop/scripts && TEST_CACHED_LAUNCHER=1 CARGO_NET_OFFLINE=true python3 -B -m unittest test_build_cached_version test_ci_cache test_ci_metadata test_ci_trim test_benchmark_versions

build-desktop-version:
	python3 -B apps/desktop/scripts/build_cached_version.py $${BUILD_VERSION:+--version "$$BUILD_VERSION"}

.PHONY: build-desktop-fast build-desktop-parallel
build-desktop-fast build-desktop-parallel:
	cd apps/desktop && cargo $(if $(filter 1,$(DESKTOP_PARALLEL_API)),--config profile.release.package.martyrdom-api.codegen-units=8) rustc --release --locked --bin martyrdom-desktop -- $(if $(filter build-desktop-fast,$@),-C link-arg=-fuse-ld=lld) -C codegen-units=8

test-desktop:
	cd apps/desktop && cargo test --all-targets --locked

test: test-api test-web test-desktop test-launcher test-crates test-techniques

test-api:
	cd apps/api && cargo test --all-targets --locked

test-web:
	cd apps/web && npm test -- --run

test-launcher:
	$(PYTHON) scripts/verify_packages.py run --group launcher --action check --action test

test-crates:
	$(PYTHON) scripts/verify_packages.py run --group crates --action check --action test

test-techniques:
	$(PYTHON) scripts/techniques.py test

verify: verify-inventory test

verify-inventory:
	$(PYTHON) scripts/techniques.py validate
	$(PYTHON) scripts/verify_packages.py list --group all

verify-dry-run:
	$(PYTHON) scripts/techniques.py validate
	$(PYTHON) scripts/verify_packages.py run --group all --action fmt --action check --action test --dry-run

build: build-api build-web build-desktop

build-api:
	cd apps/api && cargo build --release --locked

build-web:
	cd apps/web && npm run build

fmt:
	cd apps/api && cargo fmt
	$(PYTHON) scripts/verify_packages.py run --group all --action fmt
