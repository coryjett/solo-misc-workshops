# G6 guardrail service image: a small ExtMCP policy server (gRPC). Built and imported by the G6 module setup.
FROM python:3.12-slim
RUN pip install --no-cache-dir grpcio==1.* grpcio-tools==1.*
WORKDIR /app
COPY ext_mcp.proto guard.py ./
RUN python -m grpc_tools.protoc -I. --python_out=. --grpc_python_out=. ext_mcp.proto
EXPOSE 9001
CMD ["python", "-u", "guard.py"]
