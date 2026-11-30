FROM docker.io/library/python:3.12.13-slim-bookworm AS build
WORKDIR /src
RUN python -m venv /opt/venv
COPY requirements.txt ./
RUN /opt/venv/bin/pip install --no-cache-dir --only-binary=:all: -r requirements.txt grpcio-tools==1.78.0 setuptools==82.0.1
COPY proto/ ./proto/
RUN mkdir /generated && /opt/venv/bin/python -m grpc_tools.protoc -I proto/dcsm/v1 --python_out=/generated --grpc_python_out=/generated proto/dcsm/v1/dcsm.proto \
    && /opt/venv/bin/pip uninstall -y grpcio-tools setuptools

FROM docker.io/library/python:3.12.13-slim-bookworm
WORKDIR /opt/dcsm
COPY --from=build /opt/venv /opt/venv
COPY --from=build /generated/ ./
COPY --chown=10001:10001 app/ ./app/
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python", "-m", "app.web.main"]
