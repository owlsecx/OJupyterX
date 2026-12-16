from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "server": ("jupyter_server_config-hardened.py", """# ── OJupyterX hardened baseline — jupyter_server_config.py (jupyter_server 2.x), chmod 0640 ──
import os
c = get_config()  # noqa: F821
c.ServerApp.ip = '127.0.0.1'
c.ServerApp.port = 8888
c.ServerApp.open_browser = False
c.ServerApp.allow_remote_access = False
c.ServerApp.trust_xheaders = False
c.ServerApp.certfile = '/etc/jupyter/tls/server.crt'
c.ServerApp.keyfile = '/etc/jupyter/tls/server.key'          # 0600
# authentication — token from a 0600 EnvironmentFile, argon2 password hash
c.IdentityProvider.token = os.environ.get('JUPYTER_TOKEN')
c.PasswordIdentityProvider.hashed_password = os.environ.get('JUPYTER_PASSWORD_HASH', '')
c.PasswordIdentityProvider.password_required = True
c.PasswordIdentityProvider.allow_password_change = False
c.ServerApp.cookie_secret_file = '/etc/jupyter/cookie_secret'  # 0600
# browser security
c.ServerApp.disable_check_xsrf = False
c.ServerApp.allow_origin = ''
c.ServerApp.allow_credentials = False
c.ServerApp.tornado_settings = {'headers': {'Content-Security-Policy': "frame-ancestors 'self'"},
                                'cookie_options': {'secure': True, 'samesite': 'Lax'}}
# privileges, scope & kernels
c.ServerApp.allow_root = False
c.ServerApp.terminals_enabled = False
c.ServerApp.quit_button = False
c.ServerApp.root_dir = '/srv/notebooks'
c.ContentsManager.allow_hidden = False
c.MappingKernelManager.cull_idle_timeout = 3600
c.MappingKernelManager.cull_interval = 300
c.ServerApp.log_level = 'INFO'
"""),
    "hub": ("jupyterhub_config-hardened.py", """# ── OJupyterX hardened baseline — jupyterhub_config.py (JupyterHub 4/5) ──
# Secrets come from a 0600 EnvironmentFile: CONFIGPROXY_AUTH_TOKEN, JUPYTERHUB_CRYPT_KEY, OAUTH_CLIENT_SECRET.
import os
c = get_config()  # noqa: F821
# public entry point (TLS) and internal networking
c.JupyterHub.bind_url = 'https://0.0.0.0:443'
c.JupyterHub.ssl_cert = '/etc/jupyterhub/tls/hub.crt'
c.JupyterHub.ssl_key = '/etc/jupyterhub/tls/hub.key'      # 0600
c.JupyterHub.subdomain_host = 'https://hub.example.org'
c.JupyterHub.hub_ip = '127.0.0.1'
c.JupyterHub.internal_ssl = True
c.ConfigurableHTTPProxy.api_url = 'http://127.0.0.1:8001'
c.ConfigurableHTTPProxy.auth_token = os.environ['CONFIGPROXY_AUTH_TOKEN']
c.JupyterHub.cookie_secret_file = '/srv/jupyterhub/jupyterhub_cookie_secret'   # 0600
c.JupyterHub.db_url = 'sqlite:////srv/jupyterhub/jupyterhub.sqlite'             # 0600
c.JupyterHub.cookie_max_age_days = 7
c.JupyterHub.tornado_settings = {'headers': {'Content-Security-Policy': "frame-ancestors 'self'"}}
# authentication — external IdP with an explicit allow-list
c.JupyterHub.authenticator_class = 'generic-oauth'
c.GenericOAuthenticator.client_id = 'jupyterhub'
c.GenericOAuthenticator.client_secret = os.environ['OAUTH_CLIENT_SECRET']
c.GenericOAuthenticator.oauth_callback_url = 'https://hub.example.org/hub/oauth_callback'
c.GenericOAuthenticator.allowed_groups = {'jupyter-users'}
c.GenericOAuthenticator.admin_groups = {'jupyter-admins'}
c.Authenticator.allow_all = False
c.Authenticator.admin_users = {'k.haddad'}
c.Authenticator.enable_auth_state = False
c.JupyterHub.admin_access = False
# spawner — isolated, limited, no user config overrides
c.JupyterHub.spawner_class = 'systemdspawner.SystemdSpawner'
c.Spawner.mem_limit = '2G'
c.Spawner.cpu_limit = 1.0
c.Spawner.disable_user_config = True
c.Spawner.notebook_dir = '~/notebooks'
c.Spawner.default_url = '/lab'
c.Spawner.args = ['--ServerApp.terminals_enabled=False']
c.SystemdSpawner.isolate_tmp = True
c.SystemdSpawner.isolate_devices = True
c.SystemdSpawner.disable_user_sudo = True
# idle culler with least-privilege scopes
c.JupyterHub.load_roles = [{'name': 'idle-culler', 'services': ['idle-culler'],
                            'scopes': ['list:users', 'read:users:activity', 'read:servers', 'delete:servers']}]
c.JupyterHub.services = [{'name': 'idle-culler', 'command': ['python3', '-m', 'jupyterhub_idle_culler', '--timeout=3600']}]
c.JupyterHub.log_level = 'INFO'
"""),
    "unit": ("jupyter-hardened.service", """# ── OJupyterX hardened baseline — /etc/systemd/system/jupyter.service ──
[Unit]
Description=Jupyter Server (hardened)
After=network-online.target

[Service]
Type=simple
User=jupyter
Group=jupyter
EnvironmentFile=/etc/jupyter/jupyter.env
ExecStart=/opt/jupyter/venv/bin/jupyter server --config=/etc/jupyter/jupyter_server_config.py --no-browser
WorkingDirectory=/srv/notebooks
UMask=0077
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("server", "hub", "unit"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OJX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"], "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  applies to  : " + {"all": "Jupyter Server / Notebook / Lab / Hub"}.get(r["product"],
                                                                                  PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"), "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
