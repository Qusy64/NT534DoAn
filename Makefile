# AMP Gateway - NT534 Nhom 10
PY ?= python3
SRC := src
PORT ?= 8080

export PYTHONPATH := $(SRC)

.PHONY: help install install-ml dataset train-static train-dynamic train-all \
        run run-ml test test-unit test-e2e coverage info clean

help:                      ## Liet ke cac lenh
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install:                   ## Cai dat ban KHONG ML (do an thuc hanh)
	$(PY) -m pip install -r requirements.txt

install-ml:                ## Cai dat ban CO ML (do an mon hoc)
	$(PY) -m pip install -r requirements.txt -r requirements-ml.txt

install-dev:               ## Cai dat them cong cu kiem thu
	$(PY) -m pip install -r requirements-dev.txt

dataset:                   ## Tai tap du lieu ClaMP
	$(PY) scripts/fetch_dataset.py

train-static:              ## Huan luyen mo hinh ML tinh (PE header)
	$(PY) -m amp.ml.train_static

train-dynamic:             ## Huan luyen mo hinh ML dong (bootstrap mo phong)
	$(PY) -m amp.ml.train_dynamic --bootstrap 3000

train-all: train-static train-dynamic  ## Huan luyen ca hai mo hinh

run:                       ## Chay proxy - che do RULE (ML tat)
	AMP_ML_ENABLED=0 mitmdump -s $(SRC)/amp/proxy/mitm_entry.py --listen-port $(PORT)

run-ml:                    ## Chay proxy - che do ML
	AMP_ML_ENABLED=1 mitmdump -s $(SRC)/amp/proxy/mitm_entry.py --listen-port $(PORT)

info:                      ## Xem cau hinh hien tai
	$(PY) -m amp.cli info

test-unit:                 ## Test nhanh (unit + tich hop)
	$(PY) -m pytest tests/unit tests/integration

test-e2e:                  ## Test dau-cuoi THAT (mitmdump + HTTP that, cham)
	$(PY) -m pytest tests/e2e

test:                      ## Chay toan bo test
	$(PY) -m pytest

coverage:                  ## Do do bao phu ma nguon
	$(PY) -m pytest --cov=amp --cov-report=term-missing --cov-report=html

clean:                     ## Don file tam
	rm -rf .pytest_cache htmlcov .coverage data/quarantine data/extracted
	find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
