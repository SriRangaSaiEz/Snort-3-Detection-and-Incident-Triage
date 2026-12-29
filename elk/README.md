# Optional: send the alerts to ELK

**Status: unverified.** This optional configuration has not been tested end to end. The standalone HTML dashboard works independently. Elasticsearch authentication is disabled for this local lab. Keep the published ports bound to loopback and use only disposable synthetic data.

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

This directory contains no exported Kibana dashboard. Stop the optional services from this directory with `docker compose down`.
