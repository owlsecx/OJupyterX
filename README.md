<h1 align="center">🦉 OJupyterX</h1>

<p align="center"><b>Offline Jupyter / JupyterHub Configuration Auditor</b><br/>
jupyter_server / notebook_config · jupyterhub_config · auth · binds · XSRF · CORS · TLS · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OJupyterX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only Jupyter deployments you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OJupyterX audits Jupyter Server / Notebook and JupyterHub configuration from disk,
strictly read-only. It parses Python config files via `ast` — **never executed** —
plus JSON configs, traitlets command-line flags and systemd unit files. It flags
missing or weak authentication (empty token / password), open binds (`0.0.0.0`),
disabled XSRF, permissive CORS / `allow_origin`, HTTP without TLS, running as
root, world-readable secrets, dangerous content-security settings and terminal /
kernel exposure. Each finding maps to a CWE and a MITRE ATT&CK technique, is
scored into an A–F grade, and can be exported as TXT / Markdown / JSON / CSV /
SARIF, with hardened templates included.

## 💭 Why I built this

A Jupyter server is a remote Python shell; one careless line — `ip = '0.0.0.0'`,
an empty token, `allow_root`, `disable_check_xsrf` — turns it into an open RCE
endpoint. Configs are Python, so you can't safely `import` them to inspect them.
I wanted a tool that reads them with `ast` without executing anything, checks the
Server, Notebook and Hub configs together, and produces a gradeable, CI-friendly
report plus the hardened template to fix it.

## ✨ Features

- **Jupyter Server / Notebook** config checks — auth, bind IP, XSRF, CORS,
  TLS, root, open-browser, terminals, content security
- **JupyterHub** config checks — network, spawner, auth, admin
- **Safe parsing** — Python configs via `ast` (never executed), JSON,
  traitlets CLI flags, systemd unit files
- **Generic** — secrets, runtime files, permissions, hygiene
- **Framework mapping** — CWE + MITRE ATT&CK, severity, A–F grade
- `--root`-aware discovery for extracted filesystem trees
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue (`--list-rules` / `--explain`)
- **Self-test** (`--demo`) with an insecure sample deployment
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OJupyterX.git
cd OJupyterX
pip install .          # installs the `OJupyterX` command
# or: python3 -m ojupyterx
```

## 🚀 Usage

```bash
OJupyterX                                               # interactive menu
OJupyterX --demo                                        # insecure sample deployment
OJupyterX --server ~/.jupyter/jupyter_server_config.py  # audit a server config
OJupyterX --hub /etc/jupyterhub/jupyterhub_config.py    # audit a hub config
OJupyterX --root ./rootfs --scan                        # audit an extracted tree
OJupyterX --server cfg.py --format sarif -o out.sarif --fail-on high
OJupyterX --template server | --explain OJX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`ojupyterx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`context_helpers`, `config_reader` (HCL + ast-based safe reader), `value_helpers`,
`document_model`, `server_checks`, `checks_hub_generic`, `discovery`, `scoring`,
`rendering`, `exports`, `save_clipboard`, `demo_selftest`, `hardened_templates`,
`interactive_modules`, `main_menu`, `cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
