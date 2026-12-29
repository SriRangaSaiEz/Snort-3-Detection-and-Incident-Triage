# Optional: send the alerts to ELK

**Status: not run yet.** The lab was built on an 8 GB Mac without Docker, where
Elasticsearch, Logstash and Kibana do not fit comfortably. The files here were
checked by reading and by syntax only. Treat them as a starting point.

On a machine with Docker and about 4 GB free:

```bash
./run_demo.sh
cd elk
docker compose up -d
curl 'http://localhost:9200/snort-alerts-*/_count?pretty'
```

The count should equal the number of lines in the three `evidence/*.alerts.json`
files that do not start with `baseline_`. Then open <http://localhost:5601>, create
a data view for `snort-alerts-*` with `@timestamp`, and set the time range to
1 December 2026 (the capture date).

There is no dashboard file, because one has not been built and exported from a
running Kibana. An earlier version of this repo had a hand-written export; it
was removed because its fields did not match the index.
