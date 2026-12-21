# AMP Gateway - NT534 Nhom 10
# Tu dung Python trong .venv neu co, de khong phai "activate" truoc moi lenh.
# Tren may CAPE, python3 he thong KHONG co mitmproxy - chi venv moi co.
PY ?= $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
MITM ?= $(shell [ -x .venv/bin/mitmdump ] && echo .venv/bin/mitmdump || echo mitmdump)
SRC := src
PORT ?= 8080

export PYTHONPATH := $(SRC)

.PHONY: help install install-ml install-dev dataset train-static train-dynamic \
        train-all adversarial adversarial-real ablation benchmark benchmark-ml \
        demo demo-ml demo-list install-ember tc2 tc2-fetch tc3 tc3-fetch tc4 tc4-fetch tc5 tc5-fetch tc5-run dashboard dashboard-html usecases usecases-cape \
        cape-preflight cape-fetch \
        cape-verify cape-doctor run run-ml test test-unit test-e2e coverage info clean

help:                      ## Liet ke cac lenh
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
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

train-dynamic:             ## Huan luyen mo hinh ML dong tren du lieu Cuckoo THAT
	$(PY) -m amp.ml.train_dynamic --malbehavd data/raw/MalBehavD-V1-dataset.csv

train-all: train-static train-dynamic  ## Huan luyen ca hai mo hinh

adversarial:               ## Do do ben cua mo hinh truoc cac thu doan ne tranh
	$(PY) scripts/adversarial_check.py --self-test

adversarial-real:          ## Nhu tren nhung tren kho mau that (SAMPLES=/duong/dan)
	$(PY) scripts/adversarial_check.py --samples-dir $(SAMPLES)

demo:                      ## Demo truc tiep 14 kich ban (proxy that, khong can CAPE)
	$(PY) scripts/demo.py

demo-ml:                   ## Nhu tren nhung bat tang ML
	$(PY) scripts/demo.py --ml

demo-list:                 ## Liet ke cac kich ban demo
	$(PY) scripts/demo.py --list

ablation:                  ## Do xem bao nhieu phan cua diem so la thien lech tap du lieu
	$(PY) scripts/ablation_static.py

benchmark:                 ## So sanh luat he thong CU vs he thong MOI
	$(PY) scripts/benchmark_engines.py

benchmark-ml:              ## Nhu tren nhung bat ML o he thong moi
	$(PY) scripts/benchmark_engines.py --ml

install-ember:             ## Cai them goi cho testcase EMBER2024 / tai du lieu ngoai
	$(PY) -m pip install -r requirements-ember.txt

tc2-fetch:                 ## Testcase 2: tai mau MalwareBazaar (can AMP_MB_API_KEY)
	$(PY) scripts/fetch_malwarebazaar.py --limit 30

tc2:                       ## Testcase 2: ZIP "infected" MalwareBazaar -> header, mat khau, ML tinh (trong RAM)
	$(PY) scripts/eval_malwarebazaar.py

tc3-fetch:                 ## Testcase 3: tai EMBER2024 challenge set + model LightGBM
	$(PY) scripts/fetch_external.py ember

tc3:                       ## Testcase 3: EMBER2024 - recall truoc ma doc ne tranh tai FPR 1%
	$(PY) scripts/eval_ember2024.py

tc4-fetch:                 ## Testcase 4: tai 150 bao cao CAPEv2 that (~2.4 GB)
	$(PY) scripts/fetch_external.py hf-cape

tc4:                       ## Testcase 4: luat cu vs luat moi vs ML tren bao cao CAPEv2 that
	$(PY) scripts/eval_cape_reports.py

usecases:                  ## Chay 9 use case, thu bang chung vao demo_evidence/
	$(PY) scripts/demo_usecases.py

repeat-usecases:           ## Chay bo use case NHIEU LUOT de do do ON DINH (LUOT=5)
	bash scripts/repeat_usecases.sh

verify-usecases:           ## Kiem NGUOC: pha tung tinh nang, use case phai HONG
	$(PY) scripts/verify_usecases.py

nessus-diff:               ## UC5: doi chieu hai ban quet Nessus truoc/sau khi nhiem
	$(PY) scripts/legacy_bridge.py

usecases-cape:             ## Nhu tren nhung dung CAPE THAT (CAPE_URL=http://...)
	$(PY) scripts/demo_usecases.py --cape-url $(CAPE_URL)

deploy:                    ## Day toan bo AMP sang may CAPE va cai o do
	bash scripts/push_to_cape.sh $(TARGET)

deploy-ml:                 ## Nhu tren nhung kem tang Machine Learning
	AMP_WITH_ML=1 bash scripts/push_to_cape.sh $(TARGET)

demo-safe:                 ## Bat che do AN TOAN truoc khi quay (CAPE gia lap + kho file)
	sudo bash scripts/demo_mode.sh an-toan

demo-real:                 ## Quay ve CAPEv2 THAT (CANH BAO: co the lam reboot may lab)
	sudo bash scripts/demo_mode.sh that

demo-status:               ## Dang o che do sandbox nao
	bash scripts/demo_mode.sh trang-thai

check-ready:               ## Kiem may nay co du thu de TU QUAY VIDEO khong
	bash scripts/check_demo_ready.sh

video-terminal:            ## Quay phan TERMINAL thanh MP4/GIF (can asciinema, agg)
	bash scripts/record_demo.sh

video-browser:             ## Quay phan TRINH DUYET bang Chromium that (can playwright)
	$(PY) scripts/record_browser.py

video:                     ## Quay ca hai phan roi ghep thanh demo_video/day-du.mp4
	bash scripts/record_demo.sh
	$(PY) scripts/record_browser.py
	bash scripts/make_full_video.sh

dashboard:                 ## Bang trinh bay cho seminar / quay video (web)
	$(PY) scripts/demo_dashboard.py

dashboard-html:            ## Xuat bang trinh bay ra file HTML tinh
	$(PY) scripts/demo_dashboard.py --once bang-trinh-bay.html

tc5-fetch:                 ## Testcase 5: tai 20 phan mem that (mau lanh tinh)
	$(PY) scripts/fetch_benign_samples.py

tc5-run:                   ## Testcase 5: chay mau lanh tinh THAT trong CAPE (can may CAPE)
	$(PY) scripts/cape_batch.py --dir data/external/benign --label 0

tc5:                       ## Testcase 5: do ty le chan nham + phat hien tren cung thang do
	$(PY) scripts/measure_fpr.py --malware-dir data/external/hf_cape/JSON

cape-preflight:            ## Kiem tra may co du dieu kien cai CAPEv2 khong
	./scripts/setup_capev2.sh preflight

cape-fetch:                ## Tai script cai dat CAPEv2 chinh thuc ve
	./scripts/setup_capev2.sh fetch

cape-verify:               ## Kiem tra CAPEv2 da chay va AMP noi duoc toi no
	./scripts/setup_capev2.sh verify

cape-doctor:               ## Chan doan khi khong ket noi duoc toi CAPEv2
	./scripts/setup_capev2.sh doctor

run:                       ## Chay proxy - che do RULE (ML tat)
	AMP_ML_ENABLED=0 $(MITM) -s $(SRC)/amp/proxy/mitm_entry.py --listen-port $(PORT)

run-ml:                    ## Chay proxy - che do ML
	AMP_ML_ENABLED=1 $(MITM) -s $(SRC)/amp/proxy/mitm_entry.py --listen-port $(PORT)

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
