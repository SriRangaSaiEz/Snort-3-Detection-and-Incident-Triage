-- Loaded with the tuned rules only.

-- Alerts once when a source tries many different ports within 90 seconds.
port_scan = default_med_port_scan

-- One alert per burst: after the first, stay quiet for that address for 60 seconds.
-- With several protected hosts, a second target hit in that minute is not named.
event_filter =
{
    { gid = 1, sid = 1000010, type = 'limit', track = 'by_src', count = 1, seconds = 60 },
    { gid = 1, sid = 1000011, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
    { gid = 1, sid = 1000012, type = 'limit', track = 'by_dst', count = 1, seconds = 60 },
}
