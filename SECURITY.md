# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems. Email Carlos Gomez through the
contact details on https://www.gomezmera.io and include the version, a description, and
steps to reproduce. You should receive an acknowledgement, and a fix or explanation will
follow once the report is assessed.

## Safe use

exposure-scout discovery uses read-only AWS API calls. The optional `--confirm` mode sends
DNS, TCP, TLS and HTTP requests to discovered endpoints. Only use it against targets you
own or are explicitly authorized to test.
