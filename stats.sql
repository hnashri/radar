-- stats.sql: the questions Radar's statistics answer.
-- stats.py reads this file and runs each query in order.
-- Each query starts with a line "-- name: <title>".

-- name: 1) How many domains in each status:
SELECT status, COUNT(*)
FROM domains
GROUP BY status
ORDER BY COUNT(*) DESC;

-- name: 2) Total domains, and how many are confirmed phishing or reported:
SELECT COUNT(*),
       SUM(CASE WHEN status IN ('phishing', 'reported') THEN 1 ELSE 0 END)
FROM domains;

-- name: 3) Most targeted entities (open or confirmed leads only):
SELECT entities, COUNT(*)
FROM domains
WHERE status IN ('phishing', 'reported', 'needs_review', 'unknown', 'blocked')
GROUP BY entities
ORDER BY COUNT(*) DESC
LIMIT 10;

-- name: 4) Where did the domains come from:
SELECT COALESCE(source, 'unknown'), COUNT(*)
FROM domains
GROUP BY source
ORDER BY COUNT(*) DESC;

-- name: 5) New domains found each day:
SELECT substr(first_seen, 1, 10) AS day, COUNT(*)
FROM domains
GROUP BY day
ORDER BY day DESC
LIMIT 7;

-- name: 6) Radar runs each day (runs, total suspects):
SELECT substr(run_at, 1, 10) AS day, COUNT(*), SUM(suspects)
FROM runs
GROUP BY day
ORDER BY day DESC
LIMIT 7;

