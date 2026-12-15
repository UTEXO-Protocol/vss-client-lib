#!/bin/sh
# Wait until vss-server answers.
for _ in $(seq 120); do
  curl -s -o /dev/null -X POST http://127.0.0.1:8080/vss/getObject && exit 0
  sleep 1
done
echo "vss-server is not up" >&2
exit 1
