FROM python:3.12-alpine

WORKDIR /app

RUN pip install --no-cache-dir maxminddb lark-oapi

COPY server.py geo.py oracle_monitor.py feishu_bot.py /app/
COPY static /app/static

EXPOSE 8089

CMD ["python", "server.py", "8089"]
