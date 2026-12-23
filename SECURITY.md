# Security Policy

SENTINEL API is a prototype and has not had an independent security review. Do not use it to protect production data yet.

## Reporting a vulnerability

Please report problems privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for a security bug.

Include what you found, how to reproduce it, and what you think the impact is. You will get a reply as soon as the maintainer can, and credit in the release notes if you want it.

## What counts

Anything that lets a caller bypass authentication, call a route their client is not allowed to call, reach an upstream the owner did not configure, or leak credentials.

## Supported versions

Only the latest release and the `main` branch.

For what the project does and does not defend against, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
