# Runs the agent test suite on a real Ubuntu release with Ubuntu's own python3-cryptography.
#   docker build -f agent/tests/Dockerfile --build-arg UBUNTU=22.04 -t pm-agent-test agent
#   docker run --rm pm-agent-test
ARG UBUNTU=24.04
FROM ubuntu:${UBUNTU}
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       python3 python3-cryptography python3-pytest passwd procps openssh-client openssh-server sshpass sudo \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . /src
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]
