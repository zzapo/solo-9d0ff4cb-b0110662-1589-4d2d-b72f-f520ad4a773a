# 语法版本仅用于本地校验; 实际镜像由 docker-compose 多阶段构建
# 阶段 1: 编译 ELF 展开器
FROM gcc:14-bookworm AS builder
WORKDIR /src
COPY elf/expander.c ./expander.c
RUN mkdir -p /out && gcc -O2 -Wall -Wextra -o /out/expander expander.c

# 阶段 2: 仅标准库的 Python 运行时, 无需 pip 安装
FROM python:3.12-slim-bookworm
WORKDIR /opt/preflight
COPY --from=builder /out/expander /opt/preflight/build/expander
COPY app/ /opt/preflight/app/
RUN mkdir -p /opt/preflight/data && useradd -u 10001 preflight && \
    chown -R preflight:preflight /opt/preflight
USER preflight
ENV EXPANDER_BIN=/opt/preflight/build/expander \
    DATA_ROOT=/opt/preflight/data \
    PORT=8080
EXPOSE 8080
# 128KiB 栈上限由 ELF 自身 setrlimit 完成, 不依赖容器配置
HEALTHCHECK --interval=10s --timeout=3s --retries=6 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/batches',timeout=2).status==200 else 1)"
WORKDIR /opt/preflight/app
CMD ["python", "-I", "webapp.py"]
