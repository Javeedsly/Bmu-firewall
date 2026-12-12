import base64
import csv
import io
import json
import os
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import paramiko
except ImportError:
    paramiko = None

from grader import grade_session
from vrp_engine import AR2220ESession, SESSIONS_DIR, sanitize_student_id

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
SSH_KEY_FILE = os.path.join(BASE_DIR, "ssh_host_rsa.key")

IS_RENDER = bool(os.environ.get("RENDER"))
HTTP_PORT = int(os.environ.get("PORT", os.environ.get("BMU_HTTP_PORT", "8080")))
SSH_PORT = int(os.environ.get("BMU_SSH_PORT", "2222"))
ENABLE_SSH = os.environ.get("BMU_ENABLE_SSH", "0" if IS_RENDER else "1") == "1"
SSH_LAB_PASSWORD = os.environ.get("BMU_SSH_PASS", "bmu2026")
INSTRUCTOR_USER = os.environ.get("BMU_INSTRUCTOR_USER", "muellim")
INSTRUCTOR_PASS = os.environ.get("BMU_INSTRUCTOR_PASS", "bmu2026")

# Thread-safe registry of isolated per-student virtual AR2220E clones
_registry_lock = threading.Lock()
_sessions: dict[str, tuple[AR2220ESession, threading.Lock]] = {}


def get_student_session(student_id: str, display_name: str = "") -> tuple[AR2220ESession, threading.Lock]:
    sid = sanitize_student_id(student_id)
    with _registry_lock:
        if sid not in _sessions:
            _sessions[sid] = (AR2220ESession(sid, display_name), threading.Lock())
        elif display_name:
            _sessions[sid][0].display_name = display_name.strip()
        return _sessions[sid]


def list_all_students() -> list[dict]:
    # Load any persisted sessions from disk too
    if os.path.isdir(SESSIONS_DIR):
        for fn in os.listdir(SESSIONS_DIR):
            if fn.endswith(".json"):
                sid = fn[:-5]
                get_student_session(sid)
    rows = []
    with _registry_lock:
        items = list(_sessions.items())
    for sid, (sess, lock) in items:
        with lock:
            g = grade_session(sess.state)
            rows.append(
                {
                    "student_id": sid,
                    "display_name": sess.display_name,
                    "sysname": sess.state["sysname"],
                    "variant_a": g["variant_a"],
                    "variant_b": g["variant_b"],
                    "total": g["total"],
                    "matrix_passed": g["matrix_passed"],
                    "cmd_count": sess.state.get("cmd_count", 0),
                    "saved_files": sess.state.get("saved_files", []),
                    "last_activity": sess.state.get("last_activity", ""),
                }
            )
    rows.sort(key=lambda r: (-r["total"], r["student_id"]))
    return rows


def format_cli_grade(state: dict) -> str:
    g = grade_session(state)
    lines = [
        "=================================================================",
        f"  BMU AVTOMATIK QIYMETLENDIRME: {g['total']} / 100 bal",
        f"  Variant A (Addim 1-6): {g['variant_a']} / 50  |  Variant B (Addim 7-12): {g['variant_b']} / 50",
        "-----------------------------------------------------------------",
    ]
    for c in g["checks"]:
        mark = "[OK]  " if c["ok"] else "[--]  "
        lines.append(f"  {mark} ({c['earned']:2d}/{c['max']:2d}) {c['label']}")
    lines.append("-----------------------------------------------------------------")
    lines.append(f"  T1-T9 Tehlukesizlik Test Matrisi: {g['matrix_passed']} / 9 kecdi")
    for m in g["matrix"]:
        st = "OK  " if m["ok"] else "FAIL"
        lines.append(f"  {m['id']} [{st}] {m['source']} -> {m['dest']} | Gozlenilen:{m['expected']} / Real:{m['actual']}")
    lines.append("=================================================================")
    return "\n".join(lines)


# ======================== HTTP / WEB SERVER ========================
class LabHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # Keep console clean

    def _send_json(self, obj, code=200):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path, ctype="text/html; charset=utf-8"):
        with open(path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self):
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b"{}"
        return json.loads(body.decode("utf-8"))

    def _require_instructor(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                u, p = decoded.split(":", 1)
                if u == INSTRUCTOR_USER and p == INSTRUCTOR_PASS:
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="BMU Instructor Panel"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"Instructor login required (muellim / bmu2026).")
        return False

    def do_HEAD(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html", "/healthz"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            return
        self.send_error(404)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            return self._send_json({"ok": True, "service": "bmu-ar2220e-lab"})
        if path in ("/", "/index.html"):
            return self._send_file(os.path.join(WEB_DIR, "index.html"))
        if path in ("/instructor", "/instructor.html"):
            if not self._require_instructor():
                return
            return self._send_file(os.path.join(WEB_DIR, "instructor.html"))
        if path == "/api/students":
            if not self._require_instructor():
                return
            return self._send_json({"students": list_all_students(), "ssh_port": SSH_PORT, "ssh_pass": SSH_LAB_PASSWORD})
        if path == "/api/status":
            sid = qs.get("student_id", ["telebe01"])[0]
            name = qs.get("name", [""])[0]
            sess, lock = get_student_session(sid, name)
            with lock:
                return self._send_json(
                    {
                        "student_id": sess.student_id,
                        "display_name": sess.display_name,
                        "prompt": sess.prompt(),
                        "welcome": sess.welcome_banner(),
                        "grade": grade_session(sess.state),
                    }
                )
        if path == "/api/export.csv":
            if not self._require_instructor():
                return
            rows = list_all_students()
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Student ID", "Ad Soyad", "Hostname", "Variant A (/50)", "Variant B (/50)", "Cemi (/100)", "Test Matrisi (/9)", "Emr Sayi", "Son Fealiyyet"])
            for r in rows:
                w.writerow([r["student_id"], r["display_name"], r["sysname"], r["variant_a"], r["variant_b"], r["total"], r["matrix_passed"], r["cmd_count"], r["last_activity"]])
            data = ("\ufeff" + buf.getvalue()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="BMU_AR2220E_Lab_Qiymetler.csv"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_error(404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/exec":
            data = self._read_json()
            sid = data.get("student_id", "telebe01")
            name = data.get("name", "")
            raw_cmd = data.get("command", "")
            sess, lock = get_student_session(sid, name)
            outputs = []
            with lock:
                # Support multi-line paste cleanly!
                lines = raw_cmd.replace("\r\n", "\n").split("\n")
                for ln in lines:
                    if ln.strip().lower() in ("grade", "score", "test-matrix"):
                        outputs.append(format_cli_grade(sess.state))
                    else:
                        out = sess.execute(ln)
                        if out:
                            outputs.append(out)
                resp = {
                    "output": "\n".join(outputs),
                    "prompt": sess.prompt(),
                    "grade": grade_session(sess.state),
                }
            return self._send_json(resp)

        if path == "/api/reset":
            data = self._read_json()
            sid = data.get("student_id", "telebe01")
            sess, lock = get_student_session(sid)
            with lock:
                sess.hard_reset_sandbox()
                resp = {
                    "ok": True,
                    "prompt": sess.prompt(),
                    "welcome": sess.welcome_banner(),
                    "grade": grade_session(sess.state),
                }
            return self._send_json(resp)

        self.send_error(404)


# ======================== MULTI-USER SSHv2 SERVER (LOCAL) ========================
if paramiko is not None:
    def get_or_create_ssh_host_key():
        if os.path.exists(SSH_KEY_FILE):
            return paramiko.RSAKey(filename=SSH_KEY_FILE)
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(SSH_KEY_FILE)
        return key


    class LabSSHServer(paramiko.ServerInterface):
        def __init__(self):
            self.event = threading.Event()
            self.username = "telebe01"

        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_auth_password(self, username, password):
            self.username = sanitize_student_id(username)
            if password == SSH_LAB_PASSWORD:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

        def check_channel_shell_request(self, channel):
            self.event.set()
            return True

        def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
            return True


    def handle_ssh_client(client_sock, host_key):
        transport = None
        try:
            transport = paramiko.Transport(client_sock)
            transport.add_server_key(host_key)
            server = LabSSHServer()
            transport.start_server(server=server)
            chan = transport.accept(20)
            if chan is None:
                return
            server.event.wait(10)
            if not server.event.is_set():
                return

            sess, lock = get_student_session(server.username)

            def send_str(s: str):
                chan.sendall(s.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))

            with lock:
                send_str(sess.welcome_banner() + "\n")
                send_str("Elave lab emrleri: 'grade' (100 bal yoxla), 'exit' (cixis)\n\n")
                send_str(sess.prompt())

            buf = ""
            while True:
                data = chan.recv(1024)
                if not data:
                    break
                text = data.decode("utf-8", errors="ignore")
                for ch in text:
                    if ch in ("\x03", "\x04"):  # Ctrl+C / Ctrl+D
                        send_str("^C\n")
                        buf = ""
                        with lock:
                            sess.pending = None
                            send_str(sess.prompt())
                    elif ch in ("\x7f", "\x08"):  # Backspace
                        if buf:
                            buf = buf[:-1]
                            chan.sendall(b"\x08 \x08")
                    elif ch == "\r" or ch == "\n":
                        send_str("\n")
                        cmd = buf
                        buf = ""
                        if cmd.strip().lower() == "exit":
                            send_str("Session closed. Goodbye!\n")
                            chan.close()
                            return
                        with lock:
                            if cmd.strip().lower() in ("grade", "score", "test-matrix"):
                                out = format_cli_grade(sess.state)
                            else:
                                out = sess.execute(cmd)
                            if out:
                                send_str(out + "\n")
                            send_str(sess.prompt())
                    elif ch == "?":
                        send_str("?\n")
                        with lock:
                            out = sess.execute(buf + " ?")
                            if out:
                                send_str(out + "\n")
                            send_str(sess.prompt() + buf)
                    else:
                        buf += ch
                        chan.sendall(ch.encode("utf-8"))
        except Exception:
            pass
        finally:
            if transport:
                try:
                    transport.close()
                except Exception:
                    pass


    def run_ssh_server():
        try:
            host_key = get_or_create_ssh_host_key()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", SSH_PORT))
            sock.listen(64)
            while True:
                try:
                    client, _ = sock.accept()
                    t = threading.Thread(target=handle_ssh_client, args=(client, host_key), daemon=True)
                    t.start()
                except Exception:
                    break
        except Exception as exc:
            print(f"  [Info] SSH server basladilmadi (yalniz Web UI aktivdir): {exc}", flush=True)


def get_local_ips() -> list[str]:
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except Exception:
        pass
    return ips or ["127.0.0.1"]


def main():
    if ENABLE_SSH and paramiko is not None:
        ssh_thread = threading.Thread(target=run_ssh_server, daemon=True)
        ssh_thread.start()

    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), LabHTTPHandler)
    ips = get_local_ips()
    print("=========================================================================", flush=True)
    print("  BMU Huawei AR2220E (VRP5) Multi-User Lab Sandbox Server STARTED!", flush=True)
    print("  (Tam izole olunmus virtual klonlar — fiziki firewall-a SIFIR tesir)", flush=True)
    print("=========================================================================", flush=True)
    print(f"  HTTP Port              : {HTTP_PORT} (Health: /healthz)", flush=True)
    print(f"  Telebe Web Terminali   : http://localhost:{HTTP_PORT}/", flush=True)
    print(f"  Muellim Paneli (Score) : http://localhost:{HTTP_PORT}/instructor", flush=True)
    if ENABLE_SSH and paramiko is not None:
        for ip in ips:
            print(f"  Sebeke URL (LAN/Wi-Fi) : http://{ip}:{HTTP_PORT}/   |   /instructor", flush=True)
            print(f"  PuTTY / SSH Girisi     : ssh <telebe_id>@{ip} -p {SSH_PORT}  (Sifre: {SSH_LAB_PASSWORD})", flush=True)
    print("=========================================================================", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dayandirildi.")


if __name__ == "__main__":
    main()