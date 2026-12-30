FROM python:3.13-slim
RUN useradd --create-home checker
WORKDIR /app
COPY darksword_site_checker ./darksword_site_checker
USER checker
ENV XDG_CACHE_HOME=/tmp/cache PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-m", "darksword_site_checker.web"]
