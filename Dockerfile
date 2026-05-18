FROM python:3.12-slim

WORKDIR /secrets-broker

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

RUN mkdir -p /data

EXPOSE 8080
EXPOSE 8081
EXPOSE 8888

CMD ["python", "-m", "app.start"]
