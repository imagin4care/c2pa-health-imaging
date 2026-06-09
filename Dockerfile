FROM python:3.11-slim

WORKDIR /app

RUN pip install --upgrade pip

COPY pyproject.toml README.md ./
COPY src ./src
COPY tests ./tests

RUN pip install -e ".[dev]"

CMD ["pytest"]
