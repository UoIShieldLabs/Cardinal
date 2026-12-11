# cardinal/control — the platform control plane (central container).
# Stdlib-only (no pip deps). P2 serves student entry / identity / sessions;
# later milestones add routing to labs, orchestration and the admin dashboard
# (the orchestrator shells out to the Docker CLI, mounted/added in P4).
FROM python:3.13-slim
WORKDIR /control
COPY app.py store.py ./
ENV CARDINAL_CONTROL_APP_PORT=8008 \
    CARDINAL_CONTROL_DB=/control/state/control.db
EXPOSE 8008
CMD ["python3", "app.py"]
