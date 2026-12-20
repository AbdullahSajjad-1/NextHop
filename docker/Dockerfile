FROM python:3.12-alpine

# iproute2: ip/tc   tcpdump: captures   iputils: ping   bash: scripts
# procps: pkill/pgrep   tzdata: local timestamps   traceroute comes from busybox
RUN apk add --no-cache iproute2 tcpdump iputils bash procps tzdata

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# The project is bind-mounted at /app by docker-compose.yml, so code edits on
# the Mac are live inside the containers without a rebuild.
WORKDIR /app
CMD ["tail", "-f", "/dev/null"]
