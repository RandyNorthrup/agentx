.PHONY: format format\:check lint typecheck test test\:unit test\:integration test\:e2e test\:red build security\:audit deadcode quality quality\:ci

PWSH ?= pwsh -NoProfile -File

format:
	$(PWSH) scripts/quality.ps1 -Task format

format\:check:
	$(PWSH) scripts/quality.ps1 -Task format:check

lint:
	$(PWSH) scripts/quality.ps1 -Task lint

typecheck:
	$(PWSH) scripts/quality.ps1 -Task typecheck

test:
	$(PWSH) scripts/quality.ps1 -Task test

test\:unit:
	$(PWSH) scripts/quality.ps1 -Task test:unit

test\:integration:
	$(PWSH) scripts/quality.ps1 -Task test:integration

test\:e2e:
	$(PWSH) scripts/quality.ps1 -Task test:e2e

test\:red:
	$(PWSH) scripts/red-drills.ps1

build:
	$(PWSH) scripts/quality.ps1 -Task build

security\:audit:
	$(PWSH) scripts/quality.ps1 -Task security:audit

deadcode:
	$(PWSH) scripts/quality.ps1 -Task deadcode

quality:
	$(PWSH) scripts/quality.ps1 -Task quality

quality\:ci:
	$(PWSH) scripts/quality.ps1 -Task quality:ci
