FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend_service.py storage_service.py load_gen.py ./

CMD ["python3", "storage_service.py"]
