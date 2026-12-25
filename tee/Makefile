SHELL := /bin/bash
# The virtual environment at the repository root, the one README.md creates.
VENV  := .venv

.PHONY: venv test clean

venv:
	cd .. && python3 -m venv $(VENV) && $(VENV)/bin/pip install -q -r tee/requirements.txt -r tee/scheduler/requirements.txt
	@echo "venv ready"

test:
	cd .. && PYTHONPATH="$$PWD:$$PWD/tee:$$PWD/tee/shared:$$PWD/tee/dial_render:$$PWD/tee_platform/src" \
		$(VENV)/bin/python -m pytest -q \
		tee_platform/tests \
		tee/gen_perimeter/tests \
		tee/dial_render/tests \
		tee/examples/tiny_demo/tests \
		tee/key_broker/tests \
		tee/scheduler/tests \
		tee/verify/tests \
		tee/infra/gcp/stacks/tee_gen/tests \
		tee/infra/gcp/stacks/key_broker/tests

clean:
	find . -name __pycache__ -type d -prune -exec rm -r {} +
