-- Detection: a service IAM user's access key is used from outside the network
-- it is supposed to run from, OR a service user touches IAM credentials.
--
-- Why this rule: in this incident the very first attacker call (sts
-- GetCallerIdentity from 198.51.100.23 at 2026-07-07 09:19:44Z, 7 minutes after
-- the push) already broke the only pattern this user ever had: one NAT IP
-- (192.0.2.200), one user agent, 02:00-02:08 UTC. This rule fires on that first
-- call, 45 hours before the incident was found, and again on CreateAccessKey
-- (persistence) and on every use of the attacker's second key.
--
-- Engine: Amazon Athena over the standard CloudTrail table (CREATE TABLE from the
-- CloudTrail console: eventtime string, useridentity struct, sourceipaddress, ...).
-- Schedule: every 15 minutes over the last 20 minutes (overlap), result rows go
-- to the security on-call channel. The same query runs as-is in DuckDB against
-- the provided export (see INCIDENT.md "Testing the rule").
--
-- Tuning: the allow-list is the inventory of service users and their egress IPs.
-- A service user without an entry alerts on every call, which is intended: it
-- forces the inventory to be complete. Calls made by AWS services on the user's
-- behalf show a service hostname as source and are excluded.

WITH approved_sources (user_name, source_ip) AS (
    VALUES
        ('svc-report-export', '192.0.2.200')   -- report-exporter NAT, eu-west-1
),

service_user_events AS (
    SELECT
        eventtime,
        useridentity.username      AS user_name,
        useridentity.accesskeyid   AS access_key_id,
        sourceipaddress            AS source_ip,
        useragent                  AS user_agent,
        eventsource                AS event_source,
        eventname                  AS event_name,
        errorcode                  AS error_code
    FROM cloudtrail_logs
    WHERE useridentity.type = 'IAMUser'
      AND useridentity.username LIKE 'svc-%'
      -- scheduled run: AND eventtime > to_iso8601(current_timestamp - interval '20' minute)
)

SELECT
    e.eventtime,
    e.user_name,
    e.access_key_id,
    e.source_ip,
    e.event_source,
    e.event_name,
    coalesce(e.error_code, 'OK') AS result,
    e.user_agent,
    CASE
        WHEN e.event_name IN ('CreateAccessKey', 'UpdateAccessKey', 'CreateUser',
                              'AttachUserPolicy', 'PutUserPolicy', 'CreateLoginProfile',
                              'PutBucketPolicy', 'PutBucketAcl')
            THEN 'critical: persistence or exposure attempt by a service user'
        ELSE 'high: service user key used from an unapproved source'
    END AS reason
FROM service_user_events e
LEFT JOIN approved_sources a
       ON a.user_name = e.user_name
      AND a.source_ip = e.source_ip
WHERE e.source_ip NOT LIKE '%.amazonaws.com'
  AND (
        a.source_ip IS NULL                                   -- unknown source
     OR e.event_name IN ('CreateAccessKey', 'UpdateAccessKey', 'CreateUser',
                         'AttachUserPolicy', 'PutUserPolicy', 'CreateLoginProfile',
                         'PutBucketPolicy', 'PutBucketAcl')     -- never normal, from anywhere
  )
ORDER BY e.eventtime;
