PY ?= python
ROWS ?= 100000

.PHONY: up down seed tag test lint bench ui api demo

up:
	$(PY) tasks.py up

down:
	$(PY) tasks.py down

seed:
	$(PY) tasks.py seed --rows $(ROWS)

tag:
	$(PY) tasks.py tag

test:
	$(PY) tasks.py test

lint:
	$(PY) tasks.py lint

bench:
	$(PY) tasks.py bench

ui:
	$(PY) tasks.py ui

api:
	$(PY) tasks.py api

demo:
	$(PY) tasks.py demo --rows $(ROWS)
