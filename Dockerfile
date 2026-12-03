FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    REHEARSAL_HOST=0.0.0.0 \
    REHEARSAL_IPV6_HOST=:: \
    REHEARSAL_IPV4_HOST=0.0.0.0 \
    REHEARSAL_PORT=5000 \
    REHEARSAL_IPV6_PORT=8443 \
    REHEARSAL_IPV4_PORT=8444

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY certs.py dialer.py tls_endpoint.py app.py ./
COPY templates ./templates
COPY static ./static

RUN useradd --create-home --uid 10001 rehearsal \
    && mkdir -p /app/instance \
    && chown -R rehearsal:rehearsal /app/instance
USER rehearsal

EXPOSE 5000 8443 8444
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2)"

CMD ["python", "app.py"]
