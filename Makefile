.PHONY: check build clean

check:
	python3 tools/check_source.py
	bash -n build.sh

build: check
	./build.sh

clean:
	rm -rf build
