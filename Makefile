PYTHON ?= python3

.PHONY: bench live

bench:
	$(PYTHON) benchmark.py

live:
	bash live.sh
