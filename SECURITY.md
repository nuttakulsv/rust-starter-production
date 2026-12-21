# Security policy

## Reporting a vulnerability

Please report it privately: **Security** tab of this repository > **Report a vulnerability**. Do not open a public issue or pull request for it.

Include what an attacker can do, how to reproduce it, and the commit you tested. You will get an answer within a week, and credit in the release notes unless you would rather not.

## Scope

The code in this repository: auth and token handling, request filters, error responses, configuration, the Dockerfile and compose files. Issues in Rust, SQLx or other dependencies belong upstream, but tell us if the template's configuration makes them exploitable.

## Supported versions

Only the latest commit on `main`. Services generated from the template own their copy; watch this repository's releases for fixes worth porting.
