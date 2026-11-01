# PYTHON_SAST worker 镜像：纯标准库实现，零 pip 依赖。
FROM python:3.12-slim

WORKDIR /app

COPY bin/python-analyze /app/bin/python-analyze
COPY src/ /app/src/

RUN chmod +x /app/bin/python-analyze \
    && python3 --version

EXPOSE 18090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request;req=urllib.request.Request('http://127.0.0.1:18090/healthz');req.add_header('X-Worker-Token',os.environ.get('PYTHON_WORKER_TOKEN',''));urllib.request.urlopen(req,timeout=3)" || exit 1

ENTRYPOINT ["python3", "bin/python-analyze", "--serve", "--port", "18090"]
