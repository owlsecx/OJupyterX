# OJupyterX — Offline Jupyter / JupyterHub Configuration Auditor
# Audits Jupyter Server / Notebook and JupyterHub configuration off
# disk and read-only: parses Python configs via `ast` (never executed),
# JSON configs, traitlets command-line flags and systemd unit files.
# Flags missing/weak auth (token/password), open binds, disabled XSRF,
# permissive CORS/origins, HTTP without TLS, root execution, world-
# readable secrets, dangerous content-security and terminal/kernel
# exposure — mapping findings to CWE / MITRE ATT&CK with an A–F grade,
# hardened templates and TXT / MD / JSON / CSV / SARIF export.
# Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
