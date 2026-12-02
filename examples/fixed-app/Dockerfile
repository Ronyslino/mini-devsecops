FROM python:3.12.7-slim
RUN useradd --create-home app
WORKDIR /home/app
COPY --chown=app:app . .
RUN pip install --no-cache-dir -r requirements.txt
USER app
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/')" || exit 1
CMD ["python", "app.py"]
