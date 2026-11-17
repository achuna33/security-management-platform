# CPP_SAST worker 镜像：Python 3.12 + tree-sitter C/C++ 文法（预编译 wheel，构建期兜底源码编译）。
FROM python:3.12-slim AS builder

WORKDIR /build
COPY requirements.txt /build/requirements.txt
# build-essential 兜底：镜像源无匹配 wheel 时源码编译 tree-sitter 文法
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --prefix /install -r requirements.txt

FROM python:3.12-slim

WORKDIR /app
COPY --from=builder /install /usr/local
COPY bin/cpp-analyze /app/bin/cpp-analyze
COPY src/ /app/src/

RUN chmod +x /app/bin/cpp-analyze \
    && python3 -c "import tree_sitter, tree_sitter_c, tree_sitter_cpp; print('tree-sitter grammars OK')"

EXPOSE 18091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request;req=urllib.request.Request('http://127.0.0.1:18091/healthz');req.add_header('X-Worker-Token',os.environ.get('CPP_WORKER_TOKEN',''));urllib.request.urlopen(req,timeout=3)" || exit 1

ENTRYPOINT ["python3", "bin/cpp-analyze", "--serve", "--port", "18091"]
