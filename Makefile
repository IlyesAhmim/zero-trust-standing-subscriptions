PYTHON ?= python3

.PHONY: test setup analysis verify-data

test:
	cd artifact && $(PYTHON) -m unittest discover -s tests -v

setup:
	$(PYTHON) -m venv artifact/.venv
	artifact/.venv/bin/python -m pip install -r artifact/requirements.txt

analysis:
	cd artifact && .venv/bin/python -m analysis.make_all

verify-data:
	$(PYTHON) scripts/verify_data.py
