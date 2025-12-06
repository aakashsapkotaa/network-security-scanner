FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    nmap \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create directories for outputs
RUN mkdir -p reports/output logs cve_cache

# Set environment variables
ENV PYTHONUNBUFFERED=1

# Make main.py executable
RUN chmod +x main.py

# Default command (can be overridden)
ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
