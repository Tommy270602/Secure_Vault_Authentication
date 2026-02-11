FROM python:3.9-slim

WORKDIR /app

# Install cryptographic library
RUN pip install pycryptodome

# Copy all scripts into the container
COPY . .

# Default command (will be overridden by docker-compose)
CMD ["python", "server.py"]