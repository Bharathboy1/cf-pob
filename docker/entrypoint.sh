#!/bin/bash
# Copy api.js to /dev/shm at runtime (Docker overwrites /dev/shm with tmpfs)
mkdir -p /dev/shm/cf
cp /opt/pob/api.js /dev/shm/cf/api.js
cp /opt/pob/api-patched.js /dev/shm/cf/api-patched.js 2>/dev/null
exec python3 pob-server.py
