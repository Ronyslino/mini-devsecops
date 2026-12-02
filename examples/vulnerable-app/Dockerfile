FROM python:latest
ADD https://example.com/tool.tar.gz /opt/
ENV DB_PASSWORD=changeme123
COPY . /app
RUN pip install -r /app/requirements.txt
CMD ["python", "/app/app.py"]
