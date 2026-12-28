# MiniHoneypot Activity Report

_Generated: 2026-12-28T08:06:29Z_

## Summary

| Metric | Value |
|---|---|
| Total connection attempts | 37 |
| Unique source ips | 1 |
| Username attempts | 29 |
| Empty usernames | 2 |
| Repeated activity alerts | 1 |
| Rate limited connections | 7 |
| Capacity rejections | 0 |
| Timeouts | 1 |
| Connection errors | 0 |
| Server starts | 1 |
| First seen | 2026-12-28T08:06:25Z |
| Last seen | 2026-12-28T08:06:29Z |
| Malformed log lines skipped | 0 |

## Most frequent source IPs

| IP address | Connections |
|---|---|
| 127.0.0.1 | 37 |

## Most frequently attempted usernames

| Username | Attempts |
|---|---|
| lab-admin | 5 |
| testuser01 | 2 |
| liveness-check | 2 |
| demo\_guest | 1 |
| svc-backup | 1 |
| qa.tester | 1 |
| username | 1 |
| red-user | 1 |
| bad-bytes | 1 |
| telnet-user | 1 |

## Repeated usernames

| Username | Attempts | Distinct IPs |
|---|---|---|
| lab-admin | 5 | 1 |
| testuser01 | 2 | 1 |
| liveness-check | 2 | 1 |

## Repeated connection attempts

| IP address | Connections | Usernames | First seen | Last seen |
|---|---|---|---|---|
| 127.0.0.1 | 37 | 21 | 2026-12-28T08:06:25Z | 2026-12-28T08:06:29Z |

## Activity by time (per hour, UTC)

| Time bucket | Connections |
|---|---|
| 2026-12-28 08:00 | 37 |

## Input anomalies

| Flag | Count |
|---|---|
| invalid\_characters\_removed | 3 |
| empty | 2 |
| telnet\_negotiation\_removed | 2 |
| extra\_data\_discarded | 2 |
| non\_utf8\_bytes | 1 |
| oversized\_input | 1 |
| truncated | 1 |

## Suspicious activity summary

> Indicators below describe suspicious activity that requires investigation. Repeated connections alone do not prove malicious intent: shared/NAT addresses, monitoring probes, misconfigured clients and security research can look identical.

### 127.0.0.1 - attention: high

- 1 repeated-activity alert(s) raised by the live detector
- 37 connections in total (report threshold 5)
- 7 connection(s) refused by the rate limiter
- 21 different usernames tried (possible username enumeration)
- 5 malformed or oversized input(s)
