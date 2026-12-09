# Security policy

## Reporting a vulnerability in wheeldrift

Please use GitHub's private vulnerability reporting (**Security → Report a vulnerability**) rather than a public issue. Expect an acknowledgement within 5 working days.

In scope:

- a crafted wheel that crashes wheeldrift, exhausts memory or CPU, or escapes the archive limits;
- a crafted wheel that hides a capability wheeldrift claims to detect (a detection bypass);
- problems in the GitHub Action or the release pipeline.

Detection bypasses are welcome. Where a fix is possible they become test fixtures, and where it is not they are listed as known limitations.

## Reporting a malicious package

wheeldrift does not run a takedown service. Report malicious PyPI releases to PyPI (`security@pypi.org`, or the "Report project as malware" link on the project page).

## Handling of samples

wheeldrift only reads wheels as zip archives. It never installs, imports or executes package code. Known-malicious samples used in this research are analysed statically, inside a disposable VM, and are never redistributed in this repository. Test fixtures that imitate past incidents are synthetic and harmless.
