SHELL := /bin/bash

VENV := .venv
PYTHON := $(VENV)/bin/python
PIP := $(PYTHON) -m pip
PYTEST := $(PYTHON) -m pytest
UVICORN := $(PYTHON) -m uvicorn
TMP_DIR := tmp
DEMO_REPO := $(TMP_DIR)/gaep-demo-repo
RENDERED_EXAMPLES_DIR := $(TMP_DIR)/examples
GAEP_DB_PATH ?= $(TMP_DIR)/gaep.db
GAEP_REPO_ALLOWLIST ?= $(CURDIR)/$(DEMO_REPO)
GAEP_FILESYSTEM_ALLOWLIST ?= $(CURDIR)/$(TMP_DIR)/files

.DEFAULT_GOAL := help

.PHONY: help install demo examples dev anchor-dev test schemas postgres-smoke lockdown-demo lockdown-demo-down release-check clean-tmp

$(PYTHON):
	python3 -m venv $(VENV)

$(VENV)/.installed: requirements.txt pyproject.toml | $(PYTHON)
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt
	touch $(VENV)/.installed

help:
	@echo "GAEP Make Targets"
	@echo "  make install   - create the virtualenv and install GAEP (editable) with dev deps"
	@echo "  make demo      - create a persistent demo repo at $(DEMO_REPO)"
	@echo "  make examples  - render example JSON files into $(RENDERED_EXAMPLES_DIR)"
	@echo "  make dev       - start the API; it may change only $(DEMO_REPO) and $(TMP_DIR)/files"
	@echo "  make anchor-dev - start the reference HTTP anchor service"
	@echo "  make test      - run the test suite"
	@echo "  make schemas   - regenerate checked-in JSON Schemas"
	@echo "  make postgres-smoke - run the Docker Compose PostgreSQL proxy smoke"
	@echo "  make lockdown-demo - start a throwaway postgres with lockdown guards installed"
	@echo "  make lockdown-demo-down - remove the lockdown demo container"
	@echo "  make release-check - regenerate schemas and run the full test suite"
	@echo "  make clean-tmp - remove tmp demo data"

install: $(VENV)/.installed

demo: install
	mkdir -p $(TMP_DIR)
	$(PYTHON) scripts/demo_repo_setup.py --path $(DEMO_REPO)

examples: demo
	mkdir -p $(RENDERED_EXAMPLES_DIR)
	sed "s|__REPO_PATH__|$(CURDIR)/$(DEMO_REPO)|g" \
		examples/auto_execute_transaction.json > $(RENDERED_EXAMPLES_DIR)/auto_execute_transaction.json
	sed "s|__REPO_PATH__|$(CURDIR)/$(DEMO_REPO)|g" \
		examples/reject_transaction.json > $(RENDERED_EXAMPLES_DIR)/reject_transaction.json
	sed "s|__REPO_PATH__|$(CURDIR)/$(DEMO_REPO)|g" \
		examples/requires_approval_transaction.json > $(RENDERED_EXAMPLES_DIR)/requires_approval_transaction.json

dev: install
	mkdir -p $(TMP_DIR)/files
	GAEP_DB_PATH=$(GAEP_DB_PATH) \
	GAEP_REPO_ALLOWLIST=$(GAEP_REPO_ALLOWLIST) \
	GAEP_FILESYSTEM_ALLOWLIST=$(GAEP_FILESYSTEM_ALLOWLIST) \
	$(UVICORN) gaep.app.main:app --reload

anchor-dev: install
	mkdir -p $(TMP_DIR)
	GAEP_ANCHOR_LOG_PATH=$(CURDIR)/$(TMP_DIR)/gaep-anchor.jsonl \
	$(UVICORN) gaep.anchor_service.main:app --reload --port 8182

test: install
	$(PYTEST) -q

schemas: install
	$(PYTHON) scripts/export_schemas.py

postgres-smoke: install
	$(PYTHON) -m scripts.postgres_e2e_smoke --manage-compose

lockdown-demo: install
	$(PYTHON) -m scripts.lockdown_demo

lockdown-demo-down: install
	$(PYTHON) -m scripts.lockdown_demo --down

release-check: install
	bash scripts/release_check.sh

clean-tmp:
	rm -rf $(TMP_DIR)
