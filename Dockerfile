FROM python:3.12-slim
WORKDIR /app
COPY blackveil blackveil
COPY web web
RUN mkdir /data && useradd --system --uid 10001 blackveil && chown -R blackveil:blackveil /data
USER blackveil
EXPOSE 8080
CMD ["python","-m","blackveil.server","--host","0.0.0.0","--db","/data/blackveil.sqlite3"]
