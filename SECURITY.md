# Security policy

## Authorised use only

PortLens is a network reconnaissance tool for **defensive** use: auditing systems
you own, preparing for a penetration test you are authorised for, or learning in
an isolated lab. Scanning third-party systems without permission is illegal in
most jurisdictions and is out of scope for this project.

## Design safety choices

- Maximum 512 concurrent connections; a typo cannot create unbounded goroutines.
- CIDR expansion is limited to `/16` or smaller.
- Every dial has a timeout and honours `context.Context` cancellation.
- Banner reads are bounded to 256 bytes and stripped of control characters.
- Output never includes credentials parsed from banners.

## Reporting a vulnerability

Open an issue describing the problem and a minimal reproducer. Please do not
include scan results from systems you do not own. Reports about the scanner's
own resource usage, parsing bugs or unsafe defaults are especially welcome.
