FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /site

RUN pip install --no-cache-dir flask==3.1.2 gunicorn==27.0.1

# SITE is "shop" or "clinic"
ARG SITE=shop
COPY demo_${SITE}/ ./

# These sites are broken on purpose, so they don't run as root
USER nobody

# SITE_APP is "app" (with flaws) or "fixed_app" (repaired)
CMD ["sh", "-c", "exec gunicorn --workers 1 --threads 8 --bind 0.0.0.0:5000 ${SITE_APP:-app}:app"]