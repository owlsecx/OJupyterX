from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .context_helpers import Ctx
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_targets
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "0123456789abcdef-demo-cookie-secret", "abc123weak", "5a1b2c3d4e5f:0123456789abcdef0123456789abcdef01234567",
    "hunter2-demo-pass", "Shared-Demo-Pass-42", "d3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33f",
    "proxy-token-demo-0123456789", "svc-token-demo-abcdef0123456789", "cull-token-demo-9876543210",
    "DbPassDemo77", "owlsec_demo_aws_key_not_secret", "unit-token-demo-0123456789abcdef", "cmdline-token-demo-0011223344",
    "oauth-client-secret-demo-55aa",
]

_DEMO_SERVER_WEAK = """# OJupyterX demo — deliberately insecure jupyter_server_config.py
import os
c = get_config()  # noqa: F821
c.ServerApp.ip = '0.0.0.0'
c.ServerApp.port = 8888
c.ServerApp.token = ''
c.ServerApp.password = ''
c.ServerApp.allow_root = True
c.ServerApp.allow_origin = '*'
c.ServerApp.allow_origin_pat = '.*'
c.ServerApp.allow_credentials = True
c.ServerApp.disable_check_xsrf = True
c.ServerApp.allow_remote_access = True
c.ServerApp.open_browser = True
c.ServerApp.terminals_enabled = True
c.ServerApp.root_dir = '/'
c.ServerApp.cookie_secret = b'0123456789abcdef-demo-cookie-secret'
c.ServerApp.jpserver_extensions = {'jupyter_server_proxy': True}
c.ServerApp.tornado_settings = {'debug': True, 'headers': {
    'Content-Security-Policy': "frame-ancestors *; default-src * 'unsafe-eval'",
    'X-Frame-Options': 'ALLOWALL', 'Access-Control-Allow-Origin': '*'}}
c.ContentsManager.allow_hidden = True
c.ServerApp.log_level = 'DEBUG'
c.ServerApp.disable_check_xsfr = False   # typo: never applied
c.ServerApp.base_url = os.environ.get('JUPYTER_BASE_URL', '/')
c.ServerApp.ip = '*'                      # duplicate assignment
"""

_DEMO_NOTEBOOK_JSON = """{
  "NotebookApp": {"ip": "34.120.10.10", "port": 8888, "token": "abc123weak",
                  "password": "sha1:5a1b2c3d4e5f:0123456789abcdef0123456789abcdef01234567",
                  "certfile": "@D@/missing-notebook.pem", "notebook_dir": "/root"},
  "MappingKernelManager": {"cull_idle_timeout": 0}
}
"""

_DEMO_LAB_WEAK = """# OJupyterX demo — plaintext / fast password hashes
from jupyter_server.auth import passwd
c = get_config()  # noqa: F821
c.ServerApp.password = passwd('hunter2-demo-pass')
c.NotebookApp.password = 'sha256:1f2e3d4c5b6a:9b74c9897bac770ffc029102a200c5de'
c.PasswordIdentityProvider.password_required = False
c.ServerApp.autoreload = True
"""

_DEMO_HUB_WEAK = """# OJupyterX demo — deliberately insecure jupyterhub_config.py
c = get_config()  # noqa: F821
c.JupyterHub.authenticator_class = 'dummy'
c.DummyAuthenticator.password = 'Shared-Demo-Pass-42'
c.Authenticator.allow_all = True
c.Authenticator.admin_users = {'admin', 'alice', 'root', 'bob', 'carol', 'dave', 'erin'}
c.JupyterHub.admin_access = True
c.LocalAuthenticator.create_system_users = True
c.JupyterHub.cookie_secret = 'd3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33fd3adb33f'
c.ConfigurableHTTPProxy.auth_token = 'proxy-token-demo-0123456789'
c.ConfigurableHTTPProxy.api_url = 'http://10.0.0.5:8001'
c.JupyterHub.api_tokens = {'svc-token-demo-abcdef0123456789': 'alice'}
c.JupyterHub.services = [{'name': 'cull-idle', 'api_token': 'cull-token-demo-9876543210', 'url': 'http://10.0.0.7:9000'}]
c.JupyterHub.load_roles = [{'name': 'ops', 'scopes': ['admin:users', 'access:servers'], 'groups': ['staff']}]
c.JupyterHub.bind_url = 'http://0.0.0.0:8000'
c.JupyterHub.hub_ip = '0.0.0.0'
c.JupyterHub.internal_ssl = False
c.JupyterHub.db_url = 'postgresql://hub:DbPassDemo77@db.internal:5432/jupyterhub'
c.JupyterHub.spawner_class = 'dockerspawner.DockerSpawner'
c.JupyterHub.tornado_settings = {'headers': {'Content-Security-Policy': 'frame-ancestors *'}}
c.Spawner.cmd = ['jupyterhub-singleuser', '--allow-root']
c.Spawner.args = ['--ServerApp.token=', '--ServerApp.disable_check_xsrf=True']
c.Spawner.environment = {'AWS_SECRET_ACCESS_KEY': 'owlsec_demo_aws_key_not_secret', 'LANG': 'C.UTF-8'}
c.Spawner.notebook_dir = '/'
c.Spawner.debug = True
c.DockerSpawner.extra_host_config = {'privileged': True, 'cap_add': ['SYS_ADMIN']}
c.DockerSpawner.volumes = {'/var/run/docker.sock': '/var/run/docker.sock', 'jupyterhub-user-{username}': '/home/jovyan'}
c.GenericOAuthenticator.client_secret = 'oauth-client-secret-demo-55aa'
c.GenericOAuthenticator.tls_verify = False
"""

_DEMO_HUB_LOCAL = """# OJupyterX demo — PAM + LocalProcessSpawner with defaults
c = get_config()  # noqa: F821
c.JupyterHub.ip = '0.0.0.0'
c.JupyterHub.port = 8000
"""

_DEMO_HUB_NATIVE = """# OJupyterX demo — NativeAuthenticator open signup, privileged pods
c = get_config()  # noqa: F821
c.JupyterHub.authenticator_class = 'nativeauthenticator.NativeAuthenticator'
c.NativeAuthenticator.open_signup = True
c.JupyterHub.spawner_class = 'simple'
c.KubeSpawner.privileged = True
c.KubeSpawner.allow_privilege_escalation = True
c.KubeSpawner.uid = 0
c.JupyterHub.ssl_cert = '@D@/hub.crt'
"""

_DEMO_UNIT = """# OJupyterX demo — /etc/systemd/system/jupyter.service
[Service]
Type=simple
User=root
Environment="JUPYTER_TOKEN=unit-token-demo-0123456789abcdef" "LANG=C.UTF-8"
ExecStart=/usr/local/bin/jupyter lab --ip=0.0.0.0 --allow-root --no-browser \\
    --ServerApp.token=cmdline-token-demo-0011223344 --ServerApp.disable_check_xsrf=True --notebook-dir=/
Restart=always
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "jupyter_server_config.py": [
        ("OJX-001", "empty token, no password"), ("OJX-002", "unauthenticated on 0.0.0.0"),
        ("OJX-020", "network without TLS"), ("OJX-023", "allow_remote_access"), ("OJX-040", "allow_origin *"),
        ("OJX-041", "allow_origin_pat .*"), ("OJX-042", "credentials + *"), ("OJX-043", "disable_check_xsrf"),
        ("OJX-044", "frame-ancestors *"), ("OJX-048", "tornado debug"),
        ("OJX-050", "allow_root"), ("OJX-051", "terminals on network"), ("OJX-053", "open_browser"),
        ("OJX-054", "no kernel culling"), ("OJX-055", "server-proxy"), ("OJX-057", "DEBUG log"),
        ("OJX-060", "root_dir /"), ("OJX-062", "allow_hidden"), ("OJX-070", "inline cookie_secret"),
        ("OJX-151", "world-writable config"), ("OJX-171", "duplicate ip"), ("OJX-172", "disable_check_xsfr typo"),
        ("OJX-173", "env reference")],
    "jupyter_notebook_config.json": [
        ("OJX-006", "sha1 hash"), ("OJX-009", "static token"), ("OJX-010", "short token"), ("OJX-022", "public IP"),
        ("OJX-030", "cert without key"), ("OJX-031", "missing certfile"),         ("OJX-054", "cull 0"), ("OJX-152", "group-writable"), ("OJX-150", "world-readable with secrets")],
    "jupyter_lab_config.py": [
        ("OJX-005", "passwd('literal')"), ("OJX-007", "sha256 hash"), ("OJX-003", "password_required False"),
        ("OJX-048", "autoreload")],
    "hub-weak": [
        ("OJX-080", "DummyAuthenticator"), ("OJX-081", "dummy password inline"), ("OJX-083", "allow_all"),
        ("OJX-088", "create_system_users"), ("OJX-089", "admin_access"),         ("OJX-092", "ops role power scopes"), ("OJX-093", "service api_token"), ("OJX-096", "api_tokens"),
        ("OJX-097", "cookie_secret inline"), ("OJX-099", "proxy auth_token"), ("OJX-101", "db_url password"),
        ("OJX-036", "OAuth tls_verify False"), ("OJX-071", "client_secret"), ("OJX-110", "http bind_url 0.0.0.0"),
        ("OJX-111", "hub_ip 0.0.0.0"), ("OJX-112", "proxy api http"), ("OJX-113", "docker without internal_ssl"),
        ("OJX-114", "no subdomain_host"), ("OJX-122", "--allow-root"), ("OJX-123", "token disabled in args"),
        ("OJX-124", "no mem/cpu limits"), ("OJX-126", "AWS secret in env"),
        ("OJX-127", "privileged docker"), ("OJX-128", "docker.sock mount"), ("OJX-060", "notebook_dir /"),
        ("OJX-044", "hub CSP frame-ancestors *"), ("OJX-057", "Spawner.debug"), ("OJX-150", "world-readable")],
    "hub-local": [
        ("OJX-084", "PAM without allow-list"), ("OJX-120", "LocalProcessSpawner"), ("OJX-052", "terminals"),
        ("OJX-098", "no cookie_secret"), ("OJX-110", "ip 0.0.0.0 http")],
    "hub-native": [
        ("OJX-086", "open_signup"), ("OJX-121", "SimpleLocalProcessSpawner"), ("OJX-130", "privileged pods"),
        ("OJX-030", "ssl_cert without key")],
    "jupyter.service": [
        ("OJX-140", "User=root"), ("OJX-141", "JUPYTER_TOKEN inline"), ("OJX-142", "token on cmdline"),
        ("OJX-050", "--allow-root"), ("OJX-043", "xsrf off flag"), ("OJX-060", "--notebook-dir=/"),
        ("OJX-020", "--ip 0.0.0.0 no TLS")],
    "runtime": [
        ("OJX-153", "runtime dir 0777"), ("OJX-154", "jpserver json 0644"),
        ("OJX-011", "running server without auth"), ("OJX-155", "kernel json 0644"), ("OJX-159", "empty HMAC key"),
        ("OJX-156", "cookie secret 0644"), ("OJX-157", "sqlite 0644")],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "server": ["OJX-004", "OJX-035"], "hub": ["OJX-180", "OJX-181"], "runtime": ["OJX-160"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_hardened(which: str, base: Path) -> str:
    t = HARDENED_TEMPLATES[which][1]
    for a, b in (("/etc/jupyter/tls", str(base / "tls")), ("/etc/jupyterhub/tls", str(base / "tls")),
                 ("/srv/jupyterhub", str(base / "hubdata")), ("/etc/jupyter/cookie_secret",
                                                              str(base / "tls" / "cookie_secret"))):
        t = t.replace(a, b)
    return t

def _demo_runtime(p: Path, weak: bool) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    fm = 0o644 if weak else 0o600
    info_ = {"base_url": "/", "hostname": "0.0.0.0" if weak else "127.0.0.1", "pid": 4242, "port": 8888,
             "secure": not weak, "token": "" if weak else "<redacted-in-demo>", "password": False,
             "url": "http://0.0.0.0:8888/" if weak else "https://127.0.0.1:8888/", "version": "2.14.0"}
    _demo_write(p / "jpserver-4242.json", json.dumps(info_, indent=1), fm)
    _demo_write(p / "jpserver-4242-open.html", "<html><!-- demo --></html>\n", fm)
    _demo_write(p / "kernel-7f1e.json", json.dumps({"shell_port": 50001, "iopub_port": 50002,
                                                    "key": "" if weak else "demo-hmac-placeholder",
                                                    "signature_scheme": "hmac-sha256", "ip": "127.0.0.1"}), fm)
    _demo_write(p / "jupyterhub_cookie_secret", "DEMO\n", fm)
    _demo_write(p / "jupyterhub.sqlite", "DEMO\n", fm)
    os.chmod(p, 0o777 if weak else 0o700)
    return p

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    sub = lambda t, base: t.replace("@D@", str(base))  # noqa: E731
    weak = {
        "jupyter_server_config.py": _demo_write(w / "jupyter_server_config.py", _DEMO_SERVER_WEAK, 0o666),
        "jupyter_notebook_config.json": _demo_write(w / "jupyter_notebook_config.json", sub(_DEMO_NOTEBOOK_JSON, w), 0o664),
        "jupyter_lab_config.py": _demo_write(w / "jupyter_lab_config.py", _DEMO_LAB_WEAK, 0o600),
        "hub-weak": _demo_write(w / "hub-weak" / "jupyterhub_config.py", _DEMO_HUB_WEAK, 0o644),
        "hub-local": _demo_write(w / "hub-local" / "jupyterhub_config.py", _DEMO_HUB_LOCAL, 0o640),
        "hub-native": _demo_write(w / "hub-native" / "jupyterhub_config.py", sub(_DEMO_HUB_NATIVE, w), 0o640),
        "jupyter.service": _demo_write(w / "jupyter.service", _DEMO_UNIT, 0o644),
        "runtime": _demo_runtime(w / "jupyter" / "runtime", True),
    }
    for fn in ("server.crt", "hub.crt"):
        _demo_write(h / "tls" / fn, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for fn in ("server.key", "hub.key", "cookie_secret"):
        _demo_write(h / "tls" / fn, "DEMO PRIVATE MATERIAL PLACEHOLDER\n", 0o600)
    (h / "hubdata").mkdir(parents=True, exist_ok=True)
    _demo_write(h / "hubdata" / "jupyterhub_cookie_secret", "DEMO\n", 0o600)
    _demo_write(h / "hubdata" / "jupyterhub.sqlite", "DEMO\n", 0o600)
    os.chmod(h / "hubdata", 0o700)
    hard = {
        "server": _demo_write(h / "jupyter_server_config.py", _demo_hardened("server", h), 0o640),
        "hub": _demo_write(h / "hub" / "jupyterhub_config.py", _demo_hardened("hub", h), 0o640),
        "unit": _demo_write(h / "jupyter.service", HARDENED_TEMPLATES["unit"][1], 0o644),
        "runtime": _demo_runtime(h / "jupyter" / "runtime", False),
    }
    return {"weak": weak, "hard": hard}

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ojupyterx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        wp, hp = built["weak"], built["hard"]
        ctx = Ctx(None)
        order = list(_DEMO_EXPECT)
        kinds = {"jupyter.service": "unit", "runtime": "runtime"}
        res_w = audit_targets([(kinds.get(k, "auto"), wp[k]) for k in order], ctx)
        res_h = audit_targets([(k if k in ("unit", "runtime") else "auto", hp[k]) for k in ("server", "hub", "unit",
                                                                                          "runtime")], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {k: r for k, r in zip(order, res_w["reports"])}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r and key in ("jupyter_server_config.py", "hub-weak") and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (server + hub + unit + runtime)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(7) + " no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        section("safety")
        marker = tmp / "EXECUTED"
        probe = tmp / "probe" / "jupyter_server_config.py"
        _demo_write(probe, "c = get_config()\nopen(" + repr(str(marker)) + ", 'w').write('x')\n"
                    "c.ServerApp.ip = '127.0.0.1'\n", 0o600)
        audit_targets([("auto", probe)], ctx)
        if marker.exists():
            err("configuration code was executed!"); missed.append("safety-exec")
        else:
            ok("configuration code is parsed with ast — never executed")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened sets clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
