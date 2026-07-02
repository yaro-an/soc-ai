FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common common
COPY llm_agent llm_agent
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
CMD ["python", "-m", "llm_agent.service"]
