.PHONY: venv tools test pipeline up down audit mcp-server

ROOT_DIR := $(shell pwd)
VENV_PY := $(ROOT_DIR)/.venv/bin/python
VENV_PIP := $(ROOT_DIR)/.venv/bin/pip

venv:
	python3 -m venv .venv
	$(VENV_PIP) install --upgrade pip
	$(VENV_PIP) install -r app/requirements.txt -r mcp_server/requirements.txt pyyaml

tools:
	bash scripts/install-tools.sh

test:
	PYTHONPATH=$(ROOT_DIR)/app $(ROOT_DIR)/.venv/bin/pytest app/tests -v
	PYTHONPATH=$(ROOT_DIR) $(ROOT_DIR)/.venv/bin/pytest compliance/tests mcp_server/tests -v

pipeline:
	bash scripts/run-pipeline-local.sh

up:
	bash scripts/up.sh

down:
	bash scripts/down.sh

audit:
	PYTHONPATH=$(ROOT_DIR) $(VENV_PY) compliance/report_generator.py --output artifacts/compliance-report.html

mcp-server:
	PYTHONPATH=$(ROOT_DIR) $(VENV_PY) mcp_server/server.py
