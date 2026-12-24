FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install only the WAF's dependencies
COPY waf/requirements.txt ./waf-requirements.txt
RUN pip install --no-cache-dir -r waf-requirements.txt

# Copy only the waf/ package, not the whole project
COPY waf/ ./waf/

EXPOSE 5001 8000

# One worker only: rules, blocked IPs and counters live in this process's memory.
# 5001 is the control API, 8000 is the proxy that visitors use.
CMD ["gunicorn", "--workers", "1", "--threads", "32", "--bind", "0.0.0.0:5001", "--bind", "0.0.0.0:8000", "waf.wsgi:application"]