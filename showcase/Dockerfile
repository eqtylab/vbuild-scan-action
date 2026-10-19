# Showcase image: the scan action's scripts in a small Python image.
FROM docker.io/library/python:3.12-slim
COPY action.yaml README.md /opt/vbuild-scan-action/
COPY scripts /opt/vbuild-scan-action/scripts
CMD ["python3", "/opt/vbuild-scan-action/scripts/issue-credentials.py", "--help"]
