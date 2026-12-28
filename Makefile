# Variables
APP_NAME := nauthilus-director
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"
BIN_DIR ?= ./bin
COMMANDS := $(APP_NAME) $(APP_NAME)ctl
DOCKER ?= docker
SYSTEMD_ANALYZE ?= systemd-analyze
IMAGE_TAG ?= $(APP_NAME):$(VERSION)
CLIENT_IMAGE_TAG ?= $(APP_NAME)ctl:$(VERSION)
GO_IMAGE ?= golang:1.26.12-alpine3.24
CERTS_IMAGE ?= alpine:3.24
RUNTIME_IMAGE ?= scratch
CLIENT_RUNTIME_IMAGE ?= alpine:3.24
REVISION ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= unknown
IMAGE_SOURCE ?= https://github.com/croessner/nauthilus-director
DOCKER_BUILD_FLAGS ?=
MAN1_PAGES := docs/man/nauthilus-director.1 docs/man/nauthilus-directorctl.1
MAN5_PAGES := docs/man/nauthilus-director.yaml.5
DESTDIR ?=
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
INSTALL ?= install
INSTALL_PROGRAM ?= $(INSTALL) -m 0755
INSTALL_DATA ?= $(INSTALL) -m 0644
GOLANGCI_LINT ?= golangci-lint
GOLANGCI_NEW_FROM_REV ?= HEAD
GO ?= go
GOVULNCHECK ?= govulncheck
GOVULNCHECK_GOFLAGS ?= -mod=vendor
GOVULNCHECK_SCAN ?= package
POC_DIR := poc
E2E_SCRIPT ?= ./test/e2e/run.sh
E2E_INTEROP_SCRIPT ?= ./test/e2e/interop/run.sh
SCALE_SMOKE_SESSIONS ?= 1000
SCALE_SMOKE_HEARTBEAT_SAMPLE ?= 1000
SCALE_SMOKE_CLOSE_SAMPLE ?= 100
SCALE_SMOKE_REAP_EXPIRED ?= 100
SCALE_STRESS_SESSIONS ?= 100000
SCALE_STRESS_HEARTBEAT_SAMPLE ?= 10000
SCALE_STRESS_CLOSE_SAMPLE ?= 10000
SCALE_STRESS_REAP_EXPIRED ?= 10000

MODULE_DIRS := $(shell find . -name go.mod -not -path './poc/*' -not -path './vendor/*' -exec dirname {} \; | sort)

# Default target
all: build-check

# Build target
build:
	@if [ ! -f go.mod ]; then \
		echo "No production go.mod found yet; skipping build"; \
	else \
		mkdir -p $(BIN_DIR); \
		set -e; \
		for command in $(COMMANDS); do \
			test -d "cmd/$$command" || { echo "cmd/$$command is required"; exit 1; }; \
			echo "==> go build $$command"; \
			$(GO) build -mod=vendor -trimpath $(LDFLAGS) -o "$(BIN_DIR)/$$command" "./cmd/$$command"; \
		done; \
	fi

install: install-bin install-man

install-bin: build
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)"
	@set -e; \
	for command in $(COMMANDS); do \
		$(INSTALL_PROGRAM) "$(BIN_DIR)/$$command" "$(DESTDIR)$(BINDIR)/$$command"; \
	done

install-man:
	$(INSTALL) -d "$(DESTDIR)$(MANDIR)/man1" "$(DESTDIR)$(MANDIR)/man5"
	@set -e; \
	for page in $(MAN1_PAGES); do \
		$(INSTALL_DATA) "$$page" "$(DESTDIR)$(MANDIR)/man1/$${page##*/}"; \
	done; \
	for page in $(MAN5_PAGES); do \
		$(INSTALL_DATA) "$$page" "$(DESTDIR)$(MANDIR)/man5/$${page##*/}"; \
	done

uninstall: uninstall-bin uninstall-man

uninstall-bin:
	@set -e; \
	for command in $(COMMANDS); do \
		rm -f "$(DESTDIR)$(BINDIR)/$$command"; \
	done

uninstall-man:
	@set -e; \
	for page in $(MAN1_PAGES); do \
		rm -f "$(DESTDIR)$(MANDIR)/man1/$${page##*/}"; \
	done; \
	for page in $(MAN5_PAGES); do \
		rm -f "$(DESTDIR)$(MANDIR)/man5/$${page##*/}"; \
	done

# Build check target
build-check:
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping build-check"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> go build $$dir"; \
			(cd "$$dir" && $(GO) build -mod=vendor ./...); \
		done; \
	fi

# Clean target
clean:
	rm -rf $(BIN_DIR)

# Test and quality targets
fix:
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping go fix"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> go fix $$dir"; \
			(cd "$$dir" && $(GO) fix ./...); \
		done; \
	fi

vet:
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping go vet"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> go vet $$dir"; \
			(cd "$$dir" && $(GO) vet ./...); \
		done; \
	fi

lint-config:
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || { echo "$(GOLANGCI_LINT) not found. Install it and rerun make guardrails"; exit 1; }
	$(GOLANGCI_LINT) config verify

lint: lint-config
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping golangci-lint run"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> golangci-lint $$dir"; \
			(cd "$$dir" && $(GOLANGCI_LINT) run --new-from-rev=$(GOLANGCI_NEW_FROM_REV) ./...); \
		done; \
	fi

test:
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping go test"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> go test $$dir"; \
			(cd "$$dir" && $(GO) test -v ./...); \
		done; \
	fi

race:
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping race tests"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> go test -race $$dir"; \
			(cd "$$dir" && $(GO) test -race -short ./...); \
		done; \
	fi

e2e:
	@if [ -x "$(E2E_SCRIPT)" ]; then \
		"$(E2E_SCRIPT)"; \
	else \
		echo "No E2E runner found yet; skipping e2e"; \
	fi

e2e-interop:
	@if [ -x "$(E2E_INTEROP_SCRIPT)" ]; then \
		"$(E2E_INTEROP_SCRIPT)"; \
	else \
		echo "No interop E2E runner found yet; skipping e2e-interop"; \
	fi

docs-check:
	@test -d docs || { echo "docs/ is required"; exit 1; }
	@test -d docs/specs || { echo "docs/specs/ is required for design documents"; exit 1; }
	@test -d docs/man || { echo "docs/man/ is required for manpages"; exit 1; }
	@$(MAKE) check-docs

check-packaging:
	bash ./scripts/check-packaging.sh

check-release-hardening:
	bash ./scripts/check-release-hardening.sh
	bash ./scripts/test-docker-base-digests.sh

systemd-verify:
	@set -e; \
	if ! command -v $(SYSTEMD_ANALYZE) >/dev/null 2>&1; then \
		echo "systemd-verify: systemd-analyze is unavailable; skipping offline unit verification"; \
		exit 0; \
	fi; \
	$(SYSTEMD_ANALYZE) verify packaging/systemd/nauthilus-director.service

docker-build:
	@set -e; \
	if ! command -v $(DOCKER) >/dev/null 2>&1; then \
		echo "docker-build: Docker is unavailable; skipping $(DOCKER) build"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) info >/dev/null 2>&1; then \
		echo "docker-build: Docker daemon is unavailable; skipping $(DOCKER) build"; \
		exit 0; \
	fi; \
	$(DOCKER) build \
		--file packaging/docker/Dockerfile \
		--build-arg VERSION="$(VERSION)" \
		--build-arg REVISION="$(REVISION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg SOURCE="$(IMAGE_SOURCE)" \
		--build-arg GO_IMAGE="$(GO_IMAGE)" \
		--build-arg CERTS_IMAGE="$(CERTS_IMAGE)" \
		--build-arg RUNTIME_IMAGE="$(RUNTIME_IMAGE)" \
		--tag "$(IMAGE_TAG)" \
		$(DOCKER_BUILD_FLAGS) \
		.

docker-client-build:
	@set -e; \
	if ! command -v $(DOCKER) >/dev/null 2>&1; then \
		echo "docker-client-build: Docker is unavailable; skipping $(DOCKER) build"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) info >/dev/null 2>&1; then \
		echo "docker-client-build: Docker daemon is unavailable; skipping $(DOCKER) build"; \
		exit 0; \
	fi; \
	$(DOCKER) build \
		--file packaging/docker/Dockerfile.client \
		--build-arg VERSION="$(VERSION)" \
		--build-arg REVISION="$(REVISION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg SOURCE="$(IMAGE_SOURCE)" \
		--build-arg GO_IMAGE="$(GO_IMAGE)" \
		--build-arg CLIENT_RUNTIME_IMAGE="$(CLIENT_RUNTIME_IMAGE)" \
		--tag "$(CLIENT_IMAGE_TAG)" \
		$(DOCKER_BUILD_FLAGS) \
		.

docker-build-all: docker-build docker-client-build

.PHONY: demo-cli-smoke
demo-cli-smoke:
	DOCKER="$(DOCKER)" bash ./scripts/check-demo-cli-image.sh

docker-smoke: docker-build
	@set -e; \
	if ! command -v $(DOCKER) >/dev/null 2>&1; then \
		echo "docker-smoke: Docker is unavailable; skipping $(DOCKER) run"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) info >/dev/null 2>&1; then \
		echo "docker-smoke: Docker daemon is unavailable; skipping $(DOCKER) run"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) image inspect "$(IMAGE_TAG)" >/dev/null 2>&1; then \
		echo "docker-smoke: image $(IMAGE_TAG) is unavailable after docker-build"; \
		exit 1; \
	fi; \
	director_output="$$( \
		$(DOCKER) run --rm --network=none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,size=16m \
			--tmpfs /run/nauthilus-director:rw,noexec,nosuid,size=16m \
			"$(IMAGE_TAG)" --version \
	)"; \
	case "$$director_output" in \
		"nauthilus-director "*) printf '%s\n' "$$director_output" ;; \
		*) printf 'docker-smoke: unexpected server version output: %s\n' "$$director_output" >&2; exit 1 ;; \
	esac; \
	if $(DOCKER) run --rm --network=none --read-only \
		--tmpfs /tmp:rw,noexec,nosuid,size=16m \
		--tmpfs /run/nauthilus-director:rw,noexec,nosuid,size=16m \
		--entrypoint /usr/local/bin/nauthilus-directorctl \
		"$(IMAGE_TAG)" --version >/dev/null 2>&1; then \
		printf '%s\n' "docker-smoke: server image unexpectedly contains nauthilus-directorctl" >&2; \
		exit 1; \
	fi

docker-client-smoke: docker-client-build
	@set -e; \
	if ! command -v $(DOCKER) >/dev/null 2>&1; then \
		echo "docker-client-smoke: Docker is unavailable; skipping $(DOCKER) run"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) info >/dev/null 2>&1; then \
		echo "docker-client-smoke: Docker daemon is unavailable; skipping $(DOCKER) run"; \
		exit 0; \
	fi; \
	if ! $(DOCKER) image inspect "$(CLIENT_IMAGE_TAG)" >/dev/null 2>&1; then \
		echo "docker-client-smoke: image $(CLIENT_IMAGE_TAG) is unavailable after docker-client-build"; \
		exit 1; \
	fi; \
	ctl_output="$$( \
		$(DOCKER) run --rm --network=none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,size=16m \
			--tmpfs /run/nauthilus-directorctl:rw,noexec,nosuid,size=16m \
			"$(CLIENT_IMAGE_TAG)" --version \
	)"; \
	case "$$ctl_output" in \
		"nauthilus-directorctl "*) printf '%s\n' "$$ctl_output" ;; \
		*) printf 'docker-client-smoke: unexpected client version output: %s\n' "$$ctl_output" >&2; exit 1 ;; \
	esac; \
	man_output="$$( \
		$(DOCKER) run --rm --network=none --read-only \
			--tmpfs /tmp:rw,noexec,nosuid,size=16m \
			--tmpfs /run/nauthilus-directorctl:rw,noexec,nosuid,size=16m \
			--entrypoint man \
			"$(CLIENT_IMAGE_TAG)" nauthilus-directorctl \
	)"; \
	case "$$man_output" in \
		*"NAUTHILUS-DIRECTORCTL"*) printf '%s\n' "docker-client-smoke: client manpage present" ;; \
		*) printf '%s\n' "docker-client-smoke: nauthilus-directorctl manpage missing" >&2; exit 1 ;; \
	esac

docker-smoke-all: docker-smoke docker-client-smoke

generate-openapi:
	bash ./scripts/generate-openapi.sh

check-openapi:
	bash ./scripts/check-openapi.sh

generate-docs:
	bash ./scripts/generate-docs.sh

check-docs:
	bash ./scripts/check-docs.sh

copyright-check:
	sh ./scripts/check-go-headers.sh

guardrails: test-cluster docs-check check-packaging check-release-hardening copyright-check check-openapi fix vet lint test race e2e build-check

govulncheck:
	@command -v $(GOVULNCHECK) >/dev/null 2>&1 || { echo "$(GOVULNCHECK) not found. Install it with: go install golang.org/x/vuln/cmd/govulncheck@latest"; exit 1; }
	@if [ -z "$(MODULE_DIRS)" ]; then \
		echo "No production Go module found yet; skipping govulncheck"; \
	else \
		set -e; \
		for dir in $(MODULE_DIRS); do \
			echo "==> govulncheck $$dir"; \
			(cd "$$dir" && CGO_ENABLED=0 GOFLAGS="$(GOVULNCHECK_GOFLAGS)" $(GOVULNCHECK) -scan=$(GOVULNCHECK_SCAN) ./...); \
		done; \
	fi

release-guardrails: guardrails govulncheck

install-hooks:
	bash ./scripts/install-hooks.sh

scale-smoke:
	@if [ -z "$(SCALE_REDIS_ADDR)$(SCALE_REDIS_CLUSTER_ADDRS)" ]; then \
		echo "Set SCALE_REDIS_ADDR or SCALE_REDIS_CLUSTER_ADDRS for an explicit non-production Redis target"; \
		exit 2; \
	fi
	$(GO) run -mod=vendor ./test/scale \
		$(if $(SCALE_REDIS_ADDR),--redis-addr "$(SCALE_REDIS_ADDR)",) \
		$(if $(SCALE_REDIS_CLUSTER_ADDRS),--redis-cluster-addrs "$(SCALE_REDIS_CLUSTER_ADDRS)",) \
		$(if $(SCALE_REDIS_USERNAME),--redis-username "$(SCALE_REDIS_USERNAME)",) \
		$(if $(SCALE_REDIS_PASSWORD_FILE),--redis-password-file "$(SCALE_REDIS_PASSWORD_FILE)",) \
		$(if $(SCALE_REDIS_TLS),--tls,) \
		--sessions "$(SCALE_SMOKE_SESSIONS)" \
		--heartbeat-sample "$(SCALE_SMOKE_HEARTBEAT_SAMPLE)" \
		--close-sample "$(SCALE_SMOKE_CLOSE_SAMPLE)" \
		--reap-expired "$(SCALE_SMOKE_REAP_EXPIRED)"

scale-stress:
	@if [ -z "$(SCALE_REDIS_ADDR)$(SCALE_REDIS_CLUSTER_ADDRS)" ]; then \
		echo "Set SCALE_REDIS_ADDR or SCALE_REDIS_CLUSTER_ADDRS for an explicit Redis sizing target"; \
		exit 2; \
	fi
	$(GO) run -mod=vendor ./test/scale \
		$(if $(SCALE_REDIS_ADDR),--redis-addr "$(SCALE_REDIS_ADDR)",) \
		$(if $(SCALE_REDIS_CLUSTER_ADDRS),--redis-cluster-addrs "$(SCALE_REDIS_CLUSTER_ADDRS)",) \
		$(if $(SCALE_REDIS_USERNAME),--redis-username "$(SCALE_REDIS_USERNAME)",) \
		$(if $(SCALE_REDIS_PASSWORD_FILE),--redis-password-file "$(SCALE_REDIS_PASSWORD_FILE)",) \
		$(if $(SCALE_REDIS_TLS),--tls,) \
		$(if $(SCALE_ALLOW_PRODUCTION_TARGET),--allow-production-target,) \
		--sessions "$(SCALE_STRESS_SESSIONS)" \
		--heartbeat-sample "$(SCALE_STRESS_HEARTBEAT_SAMPLE)" \
		--close-sample "$(SCALE_STRESS_CLOSE_SAMPLE)" \
		--reap-expired "$(SCALE_STRESS_REAP_EXPIRED)"

# Optional proof-of-concept checks
poc-test:
	@if [ ! -f $(POC_DIR)/go.mod ]; then \
		echo "No POC Go module found"; \
	else \
		(cd $(POC_DIR) && $(GO) test -v ./...); \
	fi

poc-race:
	@if [ ! -f $(POC_DIR)/go.mod ]; then \
		echo "No POC Go module found"; \
	else \
		(cd $(POC_DIR) && $(GO) test -race -short ./...); \
	fi

# Print version
version:
	@echo $(VERSION)

.PHONY: all build install install-bin install-man uninstall uninstall-bin uninstall-man build-check clean fix vet lint-config lint test race e2e e2e-interop docs-check check-packaging check-release-hardening systemd-verify docker-build docker-client-build docker-build-all docker-smoke docker-client-smoke docker-smoke-all generate-openapi check-openapi generate-docs check-docs copyright-check guardrails govulncheck release-guardrails install-hooks scale-smoke scale-stress poc-test poc-race version

# Exercise real Cluster routing in addition to standalone Redis-compatible tests.
test-cluster:
	./test/redis-cluster/run.sh $(GO) test -count=1 -v ./internal/state -run '^TestRedisCluster|^TestKeyBuilderRejectsNamespaceHashTags$$'

.PHONY: test-cluster
