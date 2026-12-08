# pwn-mcp sandbox image: MCP server + CTF pwn toolchain.
#   docker build -t pwn-mcp .
#   docker build -t pwn-mcp:ghidra --build-arg WITH_GHIDRA=1 .   # adds Ghidra 12.1.4 + ReVa (+2 GB)
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-dev build-essential gdb gdb-multiarch file binutils \
        patchelf qemu-user ruby ruby-dev ca-certificates curl unzip git netcat-openbsd strace ltrace \
    && rm -rf /var/lib/apt/lists/*

# Extra root CAs for networks with a TLS-intercepting proxy: put *.crt files in extra-ca/ (usually empty).
COPY extra-ca/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt

RUN gem install --no-document one_gadget seccomp-tools

ENV VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:$PATH
COPY requirements.txt /opt/pwn-mcp/requirements.txt
RUN python3 -m venv $VIRTUAL_ENV && pip install --no-cache-dir -r /opt/pwn-mcp/requirements.txt

# Optional: Ghidra + ReVa (headless decompiler MCP), started as a second MCP server.
ARG WITH_GHIDRA=0
ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip
ARG GHIDRA_SHA256=ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db
ARG REVA_REF=4d2fc5b4c5f4ce00d95f0bd6bdf0c64b67e65fc2
ENV GHIDRA_INSTALL_DIR=/opt/ghidra
RUN if [ "$WITH_GHIDRA" = "1" ]; then set -e; \
      apt-get update && apt-get install -y --no-install-recommends openjdk-21-jdk-headless && rm -rf /var/lib/apt/lists/*; \
      curl -fsSL -o /tmp/g.zip "$GHIDRA_URL" && echo "$GHIDRA_SHA256  /tmp/g.zip" | sha256sum -c -; \
      unzip -q /tmp/g.zip -d /opt && mv /opt/ghidra_* $GHIDRA_INSTALL_DIR && rm /tmp/g.zip; \
      git init -q /tmp/reva && git -C /tmp/reva fetch -q --depth 1 https://github.com/cyberkaida/reverse-engineering-assistant.git $REVA_REF; \
      git -C /tmp/reva checkout -q FETCH_HEAD && mv /tmp/reva /tmp/reverse-engineering-assistant; \
      cd /tmp/reverse-engineering-assistant && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension -x test -q; \
      unzip -q dist/*.zip -d $GHIDRA_INSTALL_DIR/Ghidra/Extensions && pip install --no-cache-dir . ; \
      rm -rf /tmp/reverse-engineering-assistant /root/.gradle; \
    fi

COPY server.py reva_bridge.py runs.py /opt/pwn-mcp/
ENV PWN_MCP_WORKDIR=/work PWNLIB_NOTERM=1 TERM=dumb
WORKDIR /work
EXPOSE 8765
ENTRYPOINT ["python3", "/opt/pwn-mcp/server.py"]
CMD ["--transport", "stdio"]
