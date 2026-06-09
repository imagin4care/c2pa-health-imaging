.PHONY: help install test lint format docker-build docker-test clean

IMAGE := c2pa-health-imaging-extension

help:
	@echo "Targets:"
	@echo "  install       Install package with dev dependencies"
	@echo "  test          Run pytest locally"
	@echo "  lint          Run ruff check"
	@echo "  format        Run ruff format"
	@echo "  docker-build  Build Docker image"
	@echo "  docker-test   Run pytest in Docker"
	@echo "  clean         Remove cache directories"

install:
	pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check src tests

format:
	ruff format src tests

docker-build:
	docker build -t $(IMAGE) .

docker-test:
	docker run --rm -v "$(CURDIR):/app" -w /app $(IMAGE)

clean:
	rm -rf .pytest_cache .ruff_cache
