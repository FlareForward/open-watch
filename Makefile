.PHONY: test test312 checks live tools
test:
	python3 -I tools/leakscan.py
	python3 -m unittest discover -s tests
	$(MAKE) checks

test312:
	@if command -v python3.12 >/dev/null 2>&1; then \
		python3.12 -m unittest discover -s tests; \
	else \
		echo "Skipping tests because python3.12 is unavailable."; \
	fi

checks:
	python3 -B tools/run_selftests.py

live:
	python3 tests/live_check.py

tools:
	python3 tools/install_tools.py
