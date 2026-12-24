FROM python:3.12-alpine
WORKDIR /app
COPY gpt_guard ./gpt_guard
COPY windows ./windows
COPY main.py preflight.py ./
CMD ["python","-u","main.py","--data-dir","/app/data"]
