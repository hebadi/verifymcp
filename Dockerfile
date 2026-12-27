FROM python:3.12-slim
WORKDIR /app
COPY verifymcp_core.py main.py ./
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
# Glama / local MCP clients use stdio by default; pass no args for HTTP server on $PORT
ENTRYPOINT ["python3", "main.py"]
CMD ["--stdio"]
