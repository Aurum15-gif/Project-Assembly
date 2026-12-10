.PHONY: check build clean

check:
	python3 tools/check_source.py
	python3 -m py_compile tools/check_source.py tools/verify_artifacts.py
	bash -n build.sh

build: check
	./build.sh

clean:
	rm -rf build
