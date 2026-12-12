PYTHON ?= python3
.PHONY: verify test replay lab
verify:
	sha256sum -c docs/freeze.sha256
	sha256sum --quiet -c docs/data.sha256
test: verify
	$(PYTHON) -m unittest discover -s tests -v
replay: verify
	$(PYTHON) -m ntrace evaluate heldout -o build/replay --check
	$(PYTHON) -m ntrace evaluate endurance -o build/endurance
lab:
	bash lab/rebuild.sh 43177 1

.PHONY: recovery
recovery: verify
	sha256sum -c docs/recovery.sha256
	$(PYTHON) -m lab.recount

.PHONY: replay-recovery
replay-recovery: recovery
	sha256sum -c docs/windows.sha256
	$(PYTHON) -m lab.evidence

.PHONY: replay-public
replay-public: recovery
	sha256sum -c docs/public.sha256
	$(PYTHON) -m lab.verify_public
