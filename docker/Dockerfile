FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY cf-solve /opt/pob/cf-solve
COPY pob-server.py /opt/pob/pob-server.py
COPY profile/ /opt/pob/profile/
COPY api.js /opt/pob/api.js
COPY api-patched.js /opt/pob/api-patched.js
COPY entrypoint.sh /opt/pob/entrypoint.sh
RUN chmod +x /opt/pob/cf-solve /opt/pob/entrypoint.sh
WORKDIR /opt/pob
ENTRYPOINT ["/opt/pob/entrypoint.sh"]
