PYTHON ?= /usr/bin/python3

.PHONY: check test unit integration
check:
	@for script in scripts/*.sh; do bash -n "$$script" || exit; done
	$(PYTHON) -m compileall -q action.d scripts tests
	git diff --check
	$(PYTHON) scripts/check_public.py

unit:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

integration:
	$(PYTHON) tests/integration_test.py

test: unit integration
