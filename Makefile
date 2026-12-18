.PHONY: test run up down logs

# macOS Homebrew Python ko local network nahi dikhata; Apple wala Python use karo.
PYTHON ?= $(if $(filter Darwin,$(shell uname)),/usr/bin/python3,python3)

test:
	$(PYTHON) -B -m unittest discover -s tests

run:
	$(PYTHON) -m wifi_scanner

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f
