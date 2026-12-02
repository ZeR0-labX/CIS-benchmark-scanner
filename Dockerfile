FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /opt/cis
# Cache the locked dependency layer independently of changes to application code.
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.lock \
 && python -m pip check
RUN groupadd --gid 10001 scanner \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin scanner
# Ship application code and vetted seed archives without deployment credentials.
COPY scanner ./scanner
COPY ["CIS 规则集/导入压缩包/", "/opt/cis/packs/"]
ENV CIS_PACKS=/opt/cis/packs
# Run the web service and worker as an unprivileged user.
USER 10001:10001
EXPOSE 8080
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--threads", "4", "--timeout", "120", "scanner.web:create_app()"]

