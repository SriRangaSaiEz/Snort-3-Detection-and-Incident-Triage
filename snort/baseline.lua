-- Loaded with the baseline rules only. Same meaning as the original rule option
-- "threshold:type threshold, track by_src, count 15, seconds 5".
event_filter =
{
    { gid = 1, sid = 1000001, type = 'threshold', track = 'by_src', count = 15, seconds = 5 },
}
