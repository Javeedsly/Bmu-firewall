import copy
import datetime
import ipaddress
import json
import os
import re

SESSIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sessions")
os.makedirs(SESSIONS_DIR, exist_ok=True)


def normalize_interface(name: str) -> str:
    n = name.strip()
    m = re.match(r"^(?:gigabitethernet|ge|g)\s*(\d+/\d+/\d+(?:\.\d+)?)$", n, re.I)
    if m:
        return f"GigabitEthernet{m.group(1)}"
    return n


def normalize_port(p: str) -> str:
    mapping = {
        "www": "80",
        "http": "80",
        "https": "443",
        "dns": "53",
        "domain": "53",
        "ntp": "123",
        "bootps": "67",
        "bootpc": "68",
        "ssh": "22",
        "telnet": "23",
        "rdp": "3389",
    }
    return mapping.get(p.lower(), p.lower())


def default_state() -> dict:
    return {
        "sysname": "Huawei",
        "timezone": {"name": "UTC", "offset": "00:00:00"},
        "datetime_set": False,
        "clock_override": None,
        "banner": "",
        "telnet_enabled": True,
        "http_enabled": True,
        "https_enabled": True,
        "stelnet_enabled": False,
        "rsa_bits": 0,
        "console": {
            "auth_mode": "none",
            "password": "",
            "idle_min": 10,
            "idle_sec": 0,
        },
        "vty": {
            "acl_inbound": None,
            "auth_mode": "none",
            "protocol_inbound": "all",
            "idle_min": 10,
            "idle_sec": 0,
        },
        "aaa_users": {},
        "ssh_users": {},
        "dhcp_enabled": False,
        "ip_pools": {},
        "interfaces": {
            "GigabitEthernet0/0/0": {
                "description": "",
                "combo_port": "auto",
                "ip": None,
                "mask": None,
                "shutdown": False,
                "zone": None,
                "nat_outbound": None,
                "nat_servers": [],
                "dhcp_select": None,
                "traffic_filter_in": None,
            },
            "GigabitEthernet0/0/1": {
                "description": "",
                "ip": None,
                "mask": None,
                "shutdown": False,
                "zone": None,
                "dhcp_select": None,
                "traffic_filter_in": None,
            },
            "GigabitEthernet0/0/2": {
                "description": "",
                "ip": None,
                "mask": None,
                "shutdown": False,
                "zone": None,
                "dhcp_select": None,
                "traffic_filter_in": None,
            },
        },
        "static_routes": [],
        "dns_resolve": False,
        "dns_servers": [],
        "acls": {},
        "zones": {
            "local": {"priority": 100},
            "trust": {"priority": 85},
            "dmz": {"priority": 50},
            "untrust": {"priority": 5},
        },
        "interzones": {},
        "anti_attack": {
            "enable": False,
            "tcp-syn": False,
            "icmp-flood": False,
            "udp-flood": False,
        },
        "firewall_defend": {
            "land": False,
            "smurf": False,
            "fraggle": False,
            "ping-of-death": False,
        },
        "info_center": {
            "enabled": False,
            "loghost": None,
            "source_if": None,
            "log_level": None,
        },
        "ntp_server": None,
        "saved_files": [],
        "saved_config": None,
        "reset_done": False,
        "cmd_count": 0,
        "last_activity": datetime.datetime.now().isoformat(timespec="seconds"),
    }


def sanitize_student_id(sid: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_-]", "_", sid.strip())[:40]
    return clean or "telebe_guest"


class AR2220ESession:
    """Isolated virtual Huawei AR2220E (VRP5) CLI instance for one student."""

    def __init__(self, student_id: str, display_name: str = ""):
        self.student_id = sanitize_student_id(student_id)
        self.display_name = display_name.strip() or self.student_id
        self.file_path = os.path.join(SESSIONS_DIR, f"{self.student_id}.json")
        self.state = self._load()

        # Runtime CLI context (not saved to config)
        self.view = "user"  # user, system, interface, acl, pool, aaa, ui_con, ui_vty, zone, interzone
        self.ctx = None
        self.pending = None  # interactive prompt state dict
        self.banner_buf = []
        self.banner_delim = "#"
        self.history = []

    def _load(self) -> dict:
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                base = default_state()
                base.update(data)
                if "display_name" in data and data["display_name"]:
                    self.display_name = data["display_name"]
                return base
            except Exception:
                pass
        st = default_state()
        st["display_name"] = self.display_name
        return st

    def persist(self):
        self.state["display_name"] = self.display_name
        self.state["last_activity"] = datetime.datetime.now().isoformat(timespec="seconds")
        tmp = self.file_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.file_path)

    def hard_reset_sandbox(self):
        self.state = default_state()
        self.state["display_name"] = self.display_name
        self.view = "user"
        self.ctx = None
        self.pending = None
        self.persist()

    def prompt(self) -> str:
        if self.pending:
            return self.pending.get("prompt", "")
        s = self.state["sysname"]
        if self.view == "user":
            return f"<{s}>"
        if self.view == "system":
            return f"[{s}]"
        if self.view == "interface":
            return f"[{s}-{self.ctx}]"
        if self.view == "acl":
            num = int(self.ctx)
            kind = "basic" if 2000 <= num <= 2999 else "adv"
            return f"[{s}-acl-{kind}-{num}]"
        if self.view == "pool":
            return f"[{s}-ip-pool-{self.ctx}]"
        if self.view == "aaa":
            return f"[{s}-aaa]"
        if self.view == "ui_con":
            return f"[{s}-ui-console0]"
        if self.view == "ui_vty":
            return f"[{s}-ui-vty0-4]"
        if self.view == "zone":
            return f"[{s}-zone-{self.ctx}]"
        if self.view == "interzone":
            return f"[{s}-interzone-{self.ctx[0]}-{self.ctx[1]}]"
        return f"[{s}]"

    def welcome_banner(self) -> str:
        lines = []
        if self.state["banner"]:
            lines.append(self.state["banner"])
        else:
            lines.append("=================================================================")
            lines.append("  BMU Huawei AR2220E (VRP5) Virtual Lab Sandbox")
            lines.append(f"  Tələbə Sessiyası: {self.display_name} ({self.student_id}) — Tam İzolə Olunmuş Klon")
            lines.append("  Qeyd: Bu test mühiti əsas fiziki firewall-a heç bir təsir etmir.")
            lines.append("  Kömək üçün '?' yazın, başlamaq üçün Addım 1-dən davam edin.")
            lines.append("=================================================================")
        return "\n".join(lines)

    # ---------------- Interactive prompt handlers ----------------
    def _handle_pending(self, raw_line: str) -> str:
        kind = self.pending["type"]
        ans = raw_line.strip()

        if kind == "banner":
            if self.banner_delim in raw_line:
                before = raw_line.split(self.banner_delim, 1)[0]
                if before:
                    self.banner_buf.append(before)
                self.state["banner"] = "\n".join(self.banner_buf).strip("\n")
                self.banner_buf = []
                self.pending = None
                self.persist()
                return "Info: Login banner has been configured."
            self.banner_buf.append(raw_line)
            return ""

        if kind == "reset_saved":
            self.pending = None
            if ans.lower() in ("y", "yes"):
                self.state["saved_config"] = None
                self.state["saved_files"] = [f for f in self.state["saved_files"] if f != "vrpcfg.zip"]
                self.state["reset_done"] = True
                self.persist()
                return "Info: Succeeded in clearing the configuration in the device."
            return "Info: Operation canceled."

        if kind == "reboot_save":
            if ans.lower() in ("y", "yes"):
                self.state["saved_config"] = copy.deepcopy(self.state)
                if "vrpcfg.zip" not in self.state["saved_files"]:
                    self.state["saved_files"].append("vrpcfg.zip")
            self.pending = {"type": "reboot_confirm", "prompt": "System will reboot! Continue?[Y/N]:"}
            return ""

        if kind == "reboot_confirm":
            self.pending = None
            if ans.lower() in ("y", "yes"):
                was_reset = self.state.get("reset_done", False)
                saved = self.state.get("saved_config")
                dname = self.display_name
                if saved and isinstance(saved, dict):
                    restored = copy.deepcopy(saved)
                    restored["saved_config"] = saved
                    restored["display_name"] = dname
                    self.state = restored
                else:
                    self.state = default_state()
                    self.state["display_name"] = dname
                    self.state["reset_done"] = True if was_reset else True
                self.view = "user"
                self.ctx = None
                self.persist()
                return (
                    "System is rebooting...\n"
                    "Loading flash:/AR2220E-V200R009C00SPC500.cc ............ OK!\n"
                    "Huawei Versatile Routing Platform Software (VRP 5.170) started.\n"
                    + (f"\n{self.state['banner']}\n" if self.state.get("banner") else "")
                )
            return "Info: Reboot canceled."

        if kind == "rsa_modulus":
            self.pending = None
            bits = 512 if not ans else (int(ans) if ans.isdigit() else -1)
            if bits < 512 or bits > 2048:
                return "Error: Input modulus must be between 512 and 2048."
            self.state["rsa_bits"] = bits
            self.persist()
            return (
                f"Generating {bits}-bit RSA keys...\n"
                "....................++++++\n"
                "..........++++++\n"
                "Info: Succeeded in creating RSA local key pair (Host)."
            )

        if kind == "con_pwd_1":
            if len(ans) < 6:
                self.pending = None
                return "Error: Password length must be at least 6 characters."
            self.pending = {"type": "con_pwd_2", "pwd": ans, "prompt": "Confirm password:"}
            return ""

        if kind == "con_pwd_2":
            first = self.pending["pwd"]
            self.pending = None
            if ans != first:
                return "Error: The two passwords do not match."
            self.state["console"]["password"] = ans
            self.persist()
            return "Info: Console password has been configured."

        if kind == "save":
            fname = self.pending.get("filename", "vrpcfg.zip")
            self.pending = None
            if ans.lower() in ("y", "yes"):
                snap = copy.deepcopy(self.state)
                snap["saved_config"] = None
                self.state["saved_config"] = snap
                if fname not in self.state["saved_files"]:
                    self.state["saved_files"].append(fname)
                self.persist()
                return (
                    f"It will take several seconds to save configuration file ({fname}), please wait......\n"
                    "Configuration file had been saved successfully."
                )
            return "Info: Save canceled."

        self.pending = None
        return ""

    # ---------------- Main command execution ----------------
    def execute(self, raw_line: str) -> str:
        if self.pending:
            return self._handle_pending(raw_line)

        line = raw_line.strip()
        if not line or line.startswith("#"):
            return ""

        self.state["cmd_count"] = self.state.get("cmd_count", 0) + 1
        self.history.append(line)

        if line == "?" or line.endswith(" ?"):
            return self._help(line)

        # Strip accidental pasted prompt prefixes like "<Huawei> " or "[BMU-FW-AR2220E-...] "
        line = re.sub(r"^(?:<[^>]+>|\[[^\]]+\])\s*", "", line).strip()
        if not line:
            return ""

        low = line.lower()
        tokens = line.split()
        t0 = tokens[0].lower()

        # Global return / quit
        if t0 in ("return", "ret"):
            self.view = "user"
            self.ctx = None
            return ""
        if t0 in ("quit", "q"):
            if self.view == "user":
                return "Info: You are already in User View."
            if self.view == "system":
                self.view = "user"
                self.ctx = None
            else:
                self.view = "system"
                self.ctx = None
            return ""

        # Allow display from any view!
        if t0 in ("display", "dis", "disp"):
            return self._handle_display(tokens[1:])

        # Simulated ping / dir / test-matrix
        if t0 == "ping":
            return self._handle_ping(tokens[1:])
        if t0 == "dir":
            return self._handle_dir()
        if t0 == "screen-length":
            return "Info: The configuration takes effect on the current user terminal interface only."

        # ---- USER VIEW ----
        if self.view == "user":
            if t0 in ("system-view", "sys", "sys-view"):
                self.view = "system"
                self.ctx = None
                return "Enter system view, return user view with Ctrl+Z or 'return'."
            if low.startswith("reset saved-configuration"):
                self.pending = {
                    "type": "reset_saved",
                    "prompt": "Warning: The action will delete the saved configuration in the device.\nContinue? [Y/N]:",
                }
                return ""
            if t0 == "reboot":
                self.pending = {
                    "type": "reboot_save",
                    "prompt": "Warning: All the configuration will be saved to flash:/vrpcfg.zip, Continue?[Y/N]:",
                }
                return ""
            if t0 == "clock":
                return self._handle_clock(tokens[1:])
            if t0 == "save":
                fname = tokens[1] if len(tokens) > 1 else "vrpcfg.zip"
                self.pending = {
                    "type": "save",
                    "filename": fname,
                    "prompt": f"Are you sure to save the configuration to {fname}? [Y/N]:",
                }
                return ""
            return f"Error: Unrecognized command '{line}' in User View. (Tip: type 'system-view' or '?')"

        # ---- SYSTEM VIEW & SUB-VIEWS ----
        # Allow direct clock in system view too (friendly for students)
        if t0 == "clock":
            return self._handle_clock(tokens[1:])
        if t0 == "save":
            fname = tokens[1] if len(tokens) > 1 else "vrpcfg.zip"
            self.pending = {
                "type": "save",
                "filename": fname,
                "prompt": f"Are you sure to save the configuration to {fname}? [Y/N]:",
            }
            return ""

        res = self._dispatch_view(line, tokens)
        self.persist()
        return res

    def _dispatch_view(self, line: str, tokens: list) -> str:
        if self.view == "system":
            return self._handle_system(line, tokens)
        if self.view == "interface":
            return self._handle_interface(line, tokens)
        if self.view == "acl":
            return self._handle_acl(line, tokens)
        if self.view == "pool":
            return self._handle_pool(line, tokens)
        if self.view == "aaa":
            return self._handle_aaa(line, tokens)
        if self.view == "ui_con":
            return self._handle_ui_con(line, tokens)
        if self.view == "ui_vty":
            return self._handle_ui_vty(line, tokens)
        if self.view == "zone":
            return self._handle_zone(line, tokens)
        if self.view == "interzone":
            return self._handle_interzone(line, tokens)
        return f"Error: Unrecognized command '{line}'."

    # ---------------- Clock ----------------
    def _handle_clock(self, args: list) -> str:
        if len(args) >= 4 and args[0].lower() == "timezone":
            self.state["timezone"] = {"name": args[1], "offset": args[3]}
            self.persist()
            return f"Info: Timezone set to {args[1]} (UTC+{args[3]})."
        if len(args) >= 3 and args[0].lower() == "datetime":
            self.state["datetime_set"] = True
            self.state["clock_override"] = f"{args[2]} {args[1]}"
            self.persist()
            return f"Info: System clock updated to {args[2]} {args[1]}."
        return "Error: Usage: clock timezone <name> add HH:MM:SS  |  clock datetime HH:MM:SS YYYY-MM-DD"

    # ---------------- System View ----------------
    def _handle_system(self, line: str, tokens: list) -> str:
        low = line.lower()
        t0 = tokens[0].lower()

        if t0 in ("sysname", "hostname") and len(tokens) >= 2:
            self.state["sysname"] = tokens[1]
            return ""

        if low == "undo telnet server enable":
            self.state["telnet_enabled"] = False
            return "Info: Telnet server has been disabled."
        if low == "telnet server enable":
            self.state["telnet_enabled"] = True
            return "Info: Telnet server has been enabled."
        if low == "undo http server enable":
            self.state["http_enabled"] = False
            return "Info: HTTP server has been disabled."
        if low == "undo http secure-server enable":
            self.state["https_enabled"] = False
            return "Info: HTTPS secure server has been disabled."
        if low == "stelnet server enable":
            self.state["stelnet_enabled"] = True
            return "Info: Succeeded in starting the STELNET server."
        if low == "undo stelnet server enable":
            self.state["stelnet_enabled"] = False
            return "Info: STELNET server stopped."

        # Header login information
        if low.startswith("header login information"):
            rest = line[len("header login information"):].strip()
            delim = rest[0] if rest else "#"
            after = rest[1:] if len(rest) > 1 else ""
            if after and delim in after:
                self.state["banner"] = after.split(delim, 1)[0].strip()
                return "Info: Login banner has been configured."
            self.banner_delim = delim
            self.banner_buf = [after] if after else []
            self.pending = {
                "type": "banner",
                "prompt": f"Enter TEXT message. End with the character '{delim}':",
            }
            return ""

        # User-interface
        if t0 in ("user-interface", "ui"):
            if len(tokens) >= 3 and tokens[1].lower() in ("console", "con") and tokens[2] == "0":
                self.view = "ui_con"
                self.ctx = "0"
                return ""
            if len(tokens) >= 3 and tokens[1].lower() == "vty":
                self.view = "ui_vty"
                self.ctx = "0-4"
                return ""
            return "Error: Usage: user-interface console 0 | user-interface vty 0 4"

        # RSA
        if low.startswith("rsa local-key-pair create"):
            self.pending = {
                "type": "rsa_modulus",
                "prompt": "The range of public key size is (512 ~ 2048).\nInput the bits in the modulus[default = 512]:",
            }
            return ""

        # AAA
        if t0 == "aaa":
            self.view = "aaa"
            self.ctx = None
            return ""

        # SSH user
        if t0 == "ssh" and len(tokens) >= 5 and tokens[1].lower() == "user":
            uname = tokens[2]
            u = self.state["ssh_users"].setdefault(uname, {"auth_type": None, "service_type": None})
            if tokens[3].lower() == "authentication-type":
                u["auth_type"] = tokens[4].lower()
                return "Info: Authentication type set, and will be in effect next time."
            if tokens[3].lower() == "service-type":
                u["service_type"] = tokens[4].lower()
                return f"Info: SSH user {uname} service-type set to {tokens[4].lower()}."
            return "Error: Unrecognized ssh user parameter."

        # ACL
        if t0 == "acl":
            if len(tokens) >= 3 and tokens[1].lower() == "number" and tokens[2].isdigit():
                num = tokens[2]
            elif len(tokens) >= 2 and tokens[1].isdigit():
                num = tokens[1]
            else:
                return "Error: Usage: acl [number] <2000-3999>"
            n = int(num)
            if not (2000 <= n <= 3999):
                return "Error: ACL number must be between 2000 and 3999."
            self.state["acls"].setdefault(num, {"description": "", "rules": {}})
            self.view = "acl"
            self.ctx = num
            return ""
        if low.startswith("undo acl"):
            num = tokens[-1]
            self.state["acls"].pop(num, None)
            return f"Info: ACL {num} deleted."

        # Interface
        if t0 in ("interface", "int") and len(tokens) >= 2:
            if_name = normalize_interface(" ".join(tokens[1:]))
            if not re.match(r"^GigabitEthernet0/0/[012](?:\.\d+)?$", if_name):
                return f"Error: Interface '{if_name}' does not exist on AR2220E (available: GigabitEthernet0/0/0, 0/0/1[.vid], 0/0/2)."
            if if_name not in self.state["interfaces"]:
                self.state["interfaces"][if_name] = {
                    "description": "",
                    "dot1q_vid": None,
                    "arp_broadcast": False,
                    "ip": None,
                    "mask": None,
                    "shutdown": False,
                    "zone": None,
                    "dhcp_select": None,
                    "traffic_filter_in": None,
                }
            self.view = "interface"
            self.ctx = if_name
            return ""

        # DHCP
        if low == "dhcp enable":
            self.state["dhcp_enabled"] = True
            return "Info: The operation may take a few seconds. Please wait... done."
        if low == "undo dhcp enable":
            self.state["dhcp_enabled"] = False
            return "Info: DHCP service disabled."
        if len(tokens) >= 3 and tokens[0].lower() == "ip" and tokens[1].lower() == "pool":
            pname = tokens[2]
            is_new = pname not in self.state["ip_pools"]
            self.state["ip_pools"].setdefault(
                pname,
                {
                    "gateway": None,
                    "network": None,
                    "mask": None,
                    "excluded": [],
                    "dns": [],
                    "lease": {"day": 1, "hour": 0, "minute": 0},
                },
            )
            self.view = "pool"
            self.ctx = pname
            return "Info: It is successful to create an IP address pool." if is_new else ""

        # Static route
        if low.startswith("ip route-static") and len(tokens) >= 5:
            dest, mask, nh = tokens[2], tokens[3], tokens[4]
            route = {"dest": dest, "mask": mask, "nexthop": nh}
            if route not in self.state["static_routes"]:
                self.state["static_routes"].append(route)
            return ""
        if low.startswith("undo ip route-static") and len(tokens) >= 5:
            dest, mask = tokens[3], tokens[4]
            self.state["static_routes"] = [r for r in self.state["static_routes"] if not (r["dest"] == dest and r["mask"] == mask)]
            return ""

        # DNS
        if low == "dns resolve":
            self.state["dns_resolve"] = True
            return ""
        if len(tokens) >= 3 and tokens[0].lower() == "dns" and tokens[1].lower() == "server":
            ip = tokens[2]
            if ip not in self.state["dns_servers"]:
                self.state["dns_servers"].append(ip)
            return ""

        # Firewall zone / interzone / defend
        if t0 == "firewall":
            if len(tokens) >= 3 and tokens[1].lower() == "zone":
                z = tokens[2].lower()
                self.state["zones"].setdefault(z, {"priority": 0})
                self.view = "zone"
                self.ctx = z
                return ""
            if len(tokens) >= 4 and tokens[1].lower() == "interzone":
                z1, z2 = tokens[2].lower(), tokens[3].lower()
                if z1 not in self.state["zones"] or z2 not in self.state["zones"]:
                    return "Error: Specified security zone does not exist."
                key = f"{z1}-{z2}"
                rev = f"{z2}-{z1}"
                if rev in self.state["interzones"]:
                    z1, z2 = z2, z1
                    key = rev
                self.state["interzones"].setdefault(key, {"z1": z1, "z2": z2, "firewall_enable": False, "outbound_acl": None, "inbound_acl": None})
                self.view = "interzone"
                self.ctx = (z1, z2)
                return ""
            if len(tokens) >= 4 and tokens[1].lower() == "defend" and tokens[3].lower() == "enable":
                atk = tokens[2].lower()
                if atk in self.state["firewall_defend"]:
                    self.state["firewall_defend"][atk] = True
                    return ""
                return f"Error: Unsupported firewall defend type '{atk}'."

        # Anti-attack
        if t0 == "anti-attack":
            if len(tokens) == 2 and tokens[1].lower() == "enable":
                self.state["anti_attack"]["enable"] = True
                return ""
            if len(tokens) == 3 and tokens[2].lower() == "enable":
                k = tokens[1].lower()
                if k in self.state["anti_attack"]:
                    self.state["anti_attack"][k] = True
                    return ""
            return "Error: Usage: anti-attack [tcp-syn|icmp-flood|udp-flood] enable"

        # Info-center (Syslog)
        if t0 == "info-center":
            if low == "info-center enable":
                self.state["info_center"]["enabled"] = True
                return "Info: Information center is enabled."
            if len(tokens) >= 4 and tokens[1].lower() == "loghost" and tokens[2].lower() == "source":
                self.state["info_center"]["source_if"] = normalize_interface(tokens[3])
                return ""
            if len(tokens) >= 3 and tokens[1].lower() == "loghost":
                self.state["info_center"]["loghost"] = tokens[2]
                return ""
            if "log" in low and "level" in low:
                self.state["info_center"]["log_level"] = tokens[-1].lower()
                return ""
            return "Error: Unrecognized info-center command."

        # NTP
        if t0 == "ntp-service" and len(tokens) >= 3 and tokens[1].lower() == "unicast-server":
            self.state["ntp_server"] = tokens[2]
            return ""

        return f"Error: Unrecognized command '{line}' in System View."

    # ---------------- Interface View ----------------
    def _handle_interface(self, line: str, tokens: list) -> str:
        iface = self.state["interfaces"][self.ctx]
        low = line.lower()
        t0 = tokens[0].lower()

        if t0 in ("description", "desc") and len(tokens) >= 2:
            iface["description"] = " ".join(tokens[1:])
            return ""
        if t0 == "combo-port" and len(tokens) >= 2 and tokens[1].lower() in ("copper", "fiber", "auto"):
            iface["combo_port"] = tokens[1].lower()
            return ""
        if low.startswith("dot1q termination vid") and len(tokens) >= 4 and tokens[3].isdigit():
            iface["dot1q_vid"] = int(tokens[3])
            return ""
        if low == "arp broadcast enable":
            iface["arp_broadcast"] = True
            return ""
        if t0 == "ip" and len(tokens) >= 4 and tokens[1].lower() == "address":
            ip_s, mask_s = tokens[2], tokens[3]
            try:
                if mask_s.isdigit():
                    net = ipaddress.IPv4Interface(f"{ip_s}/{mask_s}")
                    mask_s = str(net.netmask)
                else:
                    ipaddress.IPv4Interface(f"{ip_s}/{mask_s}")
            except Exception:
                return "Error: Invalid IP address or subnet mask."
            iface["ip"] = ip_s
            iface["mask"] = mask_s
            return ""
        if low == "undo ip address":
            iface["ip"] = None
            iface["mask"] = None
            return ""
        if low == "undo shutdown":
            iface["shutdown"] = False
            return ""
        if low == "shutdown":
            iface["shutdown"] = True
            return ""
        if low == "dhcp select global":
            iface["dhcp_select"] = "global"
            return ""
        if low == "undo dhcp select interface":
            iface["dhcp_select"] = None
            return ""
        if t0 == "zone" and len(tokens) >= 2:
            z = tokens[1].lower()
            if z not in self.state["zones"]:
                return f"Error: Security zone '{z}' does not exist."
            iface["zone"] = z
            return ""
        if low.startswith("nat outbound") and len(tokens) >= 3:
            iface["nat_outbound"] = tokens[2]
            return ""
        if low.startswith("nat server"):
            m = re.search(
                r"protocol\s+(\w+)\s+global\s+(\S+)\s+(\S+)\s+inside\s+(\S+)\s+(\S+)",
                line,
                re.I,
            )
            if not m:
                return "Error: Usage: nat server protocol tcp global current-interface <port> inside <ip> <port>"
            entry = {
                "protocol": m.group(1).lower(),
                "global": m.group(2).lower(),
                "global_port": normalize_port(m.group(3)),
                "inside_ip": m.group(4),
                "inside_port": normalize_port(m.group(5)),
            }
            if entry not in iface.setdefault("nat_servers", []):
                iface["nat_servers"].append(entry)
            return "Info: NAT server rule added."
        if low.startswith("traffic-filter inbound acl") and len(tokens) >= 4:
            iface["traffic_filter_in"] = tokens[3]
            return ""
        if low.startswith("undo traffic-filter inbound"):
            iface["traffic_filter_in"] = None
            return ""
        return f"Error: Unrecognized command '{line}' in Interface {self.ctx}."

    # ---------------- ACL View ----------------
    def _handle_acl(self, line: str, tokens: list) -> str:
        acl = self.state["acls"][self.ctx]
        t0 = tokens[0].lower()
        if t0 in ("description", "desc") and len(tokens) >= 2:
            acl["description"] = " ".join(tokens[1:])
            return ""
        if t0 == "rule" and len(tokens) >= 3:
            if tokens[1].isdigit():
                rnum = tokens[1]
                rbody = " ".join(tokens[2:])
            else:
                existing = [int(k) for k in acl["rules"].keys()]
                rnum = str((max(existing) + 5) if existing else 5)
                rbody = " ".join(tokens[1:])
            acl["rules"][rnum] = rbody
            return ""
        if t0 == "undo" and len(tokens) >= 3 and tokens[1].lower() == "rule":
            acl["rules"].pop(tokens[2], None)
            return ""
        return f"Error: Unrecognized command '{line}' in ACL {self.ctx}."

    # ---------------- DHCP Pool View ----------------
    def _handle_pool(self, line: str, tokens: list) -> str:
        pool = self.state["ip_pools"][self.ctx]
        t0 = tokens[0].lower()
        if t0 == "gateway-list" and len(tokens) >= 2:
            pool["gateway"] = tokens[1]
            return ""
        if t0 == "network" and len(tokens) >= 4 and tokens[2].lower() == "mask":
            pool["network"] = tokens[1]
            pool["mask"] = tokens[3]
            return ""
        if t0 == "excluded-ip-address" and len(tokens) >= 2:
            start_ip = tokens[1]
            end_ip = tokens[2] if len(tokens) >= 3 else start_ip
            rng = [start_ip, end_ip]
            if rng not in pool["excluded"]:
                pool["excluded"].append(rng)
            return ""
        if t0 == "dns-list" and len(tokens) >= 2:
            pool["dns"] = tokens[1:]
            return ""
        if t0 == "lease":
            m_d = re.search(r"day\s+(\d+)", line, re.I)
            m_h = re.search(r"hour\s+(\d+)", line, re.I)
            m_m = re.search(r"minute\s+(\d+)", line, re.I)
            pool["lease"] = {
                "day": int(m_d.group(1)) if m_d else 0,
                "hour": int(m_h.group(1)) if m_h else 0,
                "minute": int(m_m.group(1)) if m_m else 0,
            }
            return ""
        return f"Error: Unrecognized command '{line}' in IP pool {self.ctx}."

    # ---------------- AAA View ----------------
    def _handle_aaa(self, line: str, tokens: list) -> str:
        if len(tokens) >= 4 and tokens[0].lower() == "local-user":
            uname = tokens[1]
            u = self.state["aaa_users"].setdefault(uname, {"password": "", "privilege": 0, "services": []})
            sub = tokens[2].lower()
            if sub == "password" and len(tokens) >= 5:
                u["password"] = tokens[4]
                return f"Info: Local user '{uname}' password configured."
            if sub == "privilege" and len(tokens) >= 5 and tokens[3].lower() == "level":
                u["privilege"] = int(tokens[4])
                return ""
            if sub == "service-type":
                u["services"] = [s.lower() for s in tokens[3:]]
                return ""
        if len(tokens) >= 3 and tokens[0].lower() == "undo" and tokens[1].lower() == "local-user":
            self.state["aaa_users"].pop(tokens[2], None)
            return f"Info: User {tokens[2]} deleted."
        return f"Error: Unrecognized command '{line}' in AAA view."

    # ---------------- Console & VTY Views ----------------
    def _handle_ui_con(self, line: str, tokens: list) -> str:
        low = line.lower()
        if low.startswith("authentication-mode") and len(tokens) >= 2:
            self.state["console"]["auth_mode"] = tokens[1].lower()
            return ""
        if low.startswith("set authentication password cipher"):
            if len(tokens) >= 5:
                self.state["console"]["password"] = tokens[4]
                return "Info: Console password has been configured."
            self.pending = {"type": "con_pwd_1", "prompt": "Enter Password(<6-128>):"}
            return ""
        if tokens[0].lower() == "idle-timeout" and len(tokens) >= 2:
            self.state["console"]["idle_min"] = int(tokens[1])
            self.state["console"]["idle_sec"] = int(tokens[2]) if len(tokens) >= 3 else 0
            return ""
        return f"Error: Unrecognized command '{line}' in console 0."

    def _handle_ui_vty(self, line: str, tokens: list) -> str:
        low = line.lower()
        if len(tokens) >= 3 and tokens[0].lower() == "acl" and tokens[2].lower() == "inbound":
            self.state["vty"]["acl_inbound"] = tokens[1]
            return ""
        if low.startswith("authentication-mode") and len(tokens) >= 2:
            self.state["vty"]["auth_mode"] = tokens[1].lower()
            return ""
        if low.startswith("protocol inbound") and len(tokens) >= 3:
            self.state["vty"]["protocol_inbound"] = tokens[2].lower()
            return ""
        if tokens[0].lower() == "idle-timeout" and len(tokens) >= 2:
            self.state["vty"]["idle_min"] = int(tokens[1])
            self.state["vty"]["idle_sec"] = int(tokens[2]) if len(tokens) >= 3 else 0
            return ""
        return f"Error: Unrecognized command '{line}' in vty 0 4."

    # ---------------- Zone & Interzone Views ----------------
    def _handle_zone(self, line: str, tokens: list) -> str:
        z = self.ctx
        if len(tokens) >= 2 and tokens[0].lower() == "priority" and tokens[1].isdigit():
            self.state["zones"][z]["priority"] = int(tokens[1])
            return ""
        if len(tokens) >= 3 and tokens[0].lower() == "add" and tokens[1].lower() in ("interface", "int"):
            if_name = normalize_interface(" ".join(tokens[2:]))
            if if_name not in self.state["interfaces"]:
                return f"Error: Interface {if_name} does not exist. Create it first in Step 4."
            self.state["interfaces"][if_name]["zone"] = z
            return ""
        if len(tokens) >= 4 and tokens[0].lower() == "undo" and tokens[1].lower() == "add":
            if_name = normalize_interface(" ".join(tokens[3:]))
            if if_name in self.state["interfaces"] and self.state["interfaces"][if_name]["zone"] == z:
                self.state["interfaces"][if_name]["zone"] = None
            return ""
        return f"Error: Unrecognized command '{line}' in zone {z}."

    def _handle_interzone(self, line: str, tokens: list) -> str:
        z1, z2 = self.ctx
        iz = self.state["interzones"][f"{z1}-{z2}"]
        low = line.lower()
        if low == "firewall enable":
            iz["firewall_enable"] = True
            return ""
        if low == "undo firewall enable":
            iz["firewall_enable"] = False
            return ""
        if len(tokens) >= 3 and tokens[0].lower() == "packet-filter":
            acl_num = tokens[1]
            direction = tokens[2].lower()
            if direction == "outbound":
                iz["outbound_acl"] = acl_num
                return ""
            if direction == "inbound":
                iz["inbound_acl"] = acl_num
                return ""
        return f"Error: Unrecognized command '{line}' in interzone {z1}-{z2}."

    # ---------------- Display Commands ----------------
    def _handle_display(self, args: list) -> str:
        if not args:
            return "Error: Incomplete display command. Try 'display ?' or 'display current-configuration'."
        sub = " ".join(args).lower()

        if sub.startswith("ver"):
            return (
                "Huawei Versatile Routing Platform Software\n"
                "VRP (R) software, Version 5.170 (AR2200 V200R009C00SPC500)\n"
                "Copyright (C) 2011-2018 HUAWEI TECH CO., LTD\n"
                f"Huawei AR2220E Router (BMU Virtual Lab Sandbox — {self.student_id})\n"
                "SDRAM Memory Size    : 1024 M bytes\n"
                "Flash 0 Memory Size  : 512  M bytes\n"
                "Board Type           : AR2220E"
            )

        if sub.startswith("dev"):
            return (
                "AR2220E's Device status:\n"
                "Slot  Sub Type      Online   Power     Register   Alarm   Primary\n"
                "0     -   AR2220E   Present  PowerOn   Registered Normal  Master\n"
                "0     -   PWR150A   Present  PowerOn   Registered Normal  NA"
            )

        if sub.startswith("clock"):
            tz = self.state["timezone"]
            now = self.state["clock_override"] or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            return f"{now}\nTime Zone({tz['name']}) : UTC+{tz['offset']}"

        if sub.startswith("interface brief") or sub.startswith("int b"):
            lines = ["Interface                   PHY   Protocol  InUti OutUti"]
            for name in sorted(self.state["interfaces"].keys()):
                st = "down" if self.state["interfaces"][name].get("shutdown") else "up"
                lines.append(f"{name:<27} {st:<5} {st:<9} 0.01% 0.01%")
            return "\n".join(lines)

        if sub.startswith("ip interface brief") or sub.startswith("ip int b"):
            lines = ["Interface                         IP Address/Mask      Physical   Protocol"]
            for name in sorted(self.state["interfaces"].keys()):
                d = self.state["interfaces"][name]
                if d.get("ip") and d.get("mask"):
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{d['mask']}").prefixlen
                    ip_str = f"{d['ip']}/{prefix}"
                else:
                    ip_str = "unassigned"
                st = "*down" if d.get("shutdown") else "up"
                lines.append(f"{name:<33} {ip_str:<20} {st:<10} {st}")
            return "\n".join(lines)

        if sub.startswith("ip routing"):
            lines = [
                "Routing Tables: Public",
                "Destination/Mask    Proto   Pre  Cost  NextHop         Interface",
            ]
            for name, d in sorted(self.state["interfaces"].items()):
                if d.get("ip") and d.get("mask") and not d.get("shutdown"):
                    net = ipaddress.IPv4Interface(f"{d['ip']}/{d['mask']}").network
                    lines.append(f"{str(net):<19} Direct  0    0     {d['ip']:<15} {name}")
            for r in self.state["static_routes"]:
                net = ipaddress.IPv4Interface(f"{r['dest']}/{r['mask']}").network
                lines.append(f"{str(net):<19} Static  60   0     {r['nexthop']:<15} GigabitEthernet0/0/0")
            return "\n".join(lines)

        if sub.startswith("ip pool"):
            if not self.state["ip_pools"]:
                return "Info: No IP pool configured."
            out = []
            for idx, (pname, p) in enumerate(self.state["ip_pools"].items(), 1):
                le = p["lease"]
                ex_str = ", ".join(f"{a}-{b}" for a, b in p["excluded"]) or "None"
                out.append(
                    f"-------------------------------------------------------------\n"
                    f"  Pool-name  : {pname} (Pool-No: {idx})\n"
                    f"  Gateway    : {p['gateway'] or '-'}\n"
                    f"  Network    : {p['network'] or '-'}  Mask: {p['mask'] or '-'}\n"
                    f"  Excluded   : {ex_str}\n"
                    f"  DNS-list   : {' '.join(p['dns']) or '-'}\n"
                    f"  Lease      : {le['day']} Days {le['hour']} Hours {le['minute']} Minutes"
                )
            return "\n".join(out)

        if sub.startswith("ssh server"):
            return (
                f" SSH version                         :2.0\n"
                f" RSA Local Key Pair                  :{self.state['rsa_bits']}-bit\n"
                f" Stelnet server                      :{'Enable' if self.state['stelnet_enabled'] else 'Disable'}\n"
                f" Telnet server                       :{'Enable' if self.state['telnet_enabled'] else 'Disable'}"
            )

        if sub.startswith("ssh user"):
            lines = [" Username         Auth-type          Service-type"]
            for u, info in self.state["ssh_users"].items():
                lines.append(f" {u:<16} {str(info['auth_type']):<18} {str(info['service_type'])}")
            return "\n".join(lines)

        if sub.startswith("firewall zone"):
            out = []
            for zname, zinfo in self.state["zones"].items():
                ifs = [k for k, v in sorted(self.state["interfaces"].items()) if v.get("zone") == zname]
                out.append(f"zone {zname}\n priority is {zinfo['priority']}\n interface of the zone is (total number {len(ifs)}):")
                for i in ifs:
                    out.append(f"  {i}")
                out.append("")
            return "\n".join(out)

        if sub.startswith("firewall interzone"):
            parts = args[2:]
            if len(parts) >= 2:
                z1, z2 = parts[0].lower(), parts[1].lower()
                iz = self.state["interzones"].get(f"{z1}-{z2}") or self.state["interzones"].get(f"{z2}-{z1}")
                if not iz:
                    return f"Info: Interzone {z1}-{z2} not configured."
                return (
                    f"interzone {iz['z1']} {iz['z2']}\n"
                    f" firewall {'enable' if iz['firewall_enable'] else 'disable'}\n"
                    f" packet-filter {iz['inbound_acl'] or 'none'} inbound\n"
                    f" packet-filter {iz['outbound_acl'] or 'none'} outbound"
                )
            return "\n".join(
                f"interzone {v['z1']} {v['z2']} | firewall:{v['firewall_enable']} | out:{v['outbound_acl']} | in:{v['inbound_acl']}"
                for v in self.state["interzones"].values()
            ) or "Info: No interzone policies configured."

        if sub.startswith("firewall session"):
            return (
                "Current Total Sessions (Simulated): 2\n"
                "  https  VPN:public --> public  10.10.30.50:51234[203.0.113.2:2048]-->142.250.74.14:443\n"
                "  dns    VPN:public --> public  10.10.30.50:54012-->172.16.10.20:53"
            )

        if sub.startswith("nat outbound"):
            lines = ["Interface                 ACL     Type"]
            for name, d in self.state["interfaces"].items():
                if d.get("nat_outbound"):
                    lines.append(f"{name:<25} {d['nat_outbound']:<7} easyip ({d.get('ip') or 'no-ip'})")
            return "\n".join(lines) if len(lines) > 1 else "Info: No NAT outbound configured."

        if sub.startswith("nat server"):
            lines = ["Nat Server Information:"]
            found = False
            for name, d in self.state["interfaces"].items():
                for ns in d.get("nat_servers", []):
                    found = True
                    lines.append(
                        f"  Interface: {name} | Proto: {ns['protocol']} | "
                        f"Global: {ns['global']}/{ns['global_port']} -> Inside: {ns['inside_ip']}/{ns['inside_port']}"
                    )
            return "\n".join(lines) if found else "Info: No NAT server configured."

        if sub.startswith("acl"):
            target = args[1] if len(args) > 1 else "all"
            acls = self.state["acls"]
            if target != "all":
                if target not in acls:
                    return f"Info: ACL {target} does not exist."
                acls = {target: acls[target]}
            out = []
            for num, a in sorted(acls.items(), key=lambda x: int(x[0])):
                kind = "Basic" if int(num) < 3000 else "Advanced"
                out.append(f"{kind} ACL {num}, {len(a['rules'])} rules ({a['description']})")
                for rnum, rbody in sorted(a["rules"].items(), key=lambda x: int(x[0])):
                    out.append(f" rule {rnum} {rbody}")
            return "\n".join(out) or "Info: No ACL configured."

        if sub.startswith("info-center"):
            ic = self.state["info_center"]
            return (
                f"Information Center : {'enabled' if ic['enabled'] else 'disabled'}\n"
                f"Log host           : {ic['loghost'] or 'none'}\n"
                f"Log host source    : {ic['source_if'] or 'none'}\n"
                f"Log level          : {ic['log_level'] or 'default'}\n"
                f"NTP unicast-server : {self.state['ntp_server'] or 'none'}"
            )

        if sub.startswith("cur") or sub.startswith("current"):
            return self.render_running_config()

        return f"Error: Unrecognized display command 'display {sub}'."

    def _handle_ping(self, args: list) -> str:
        if not args:
            return "Error: Usage: ping <ip-address>"
        ip = args[0]
        own_ips = {d["ip"] for d in self.state["interfaces"].values() if d.get("ip")}
        if ip in own_ips or ip == "127.0.0.1":
            return (
                f"  PING {ip}: 56 data bytes, press CTRL_C to break\n"
                f"    Reply from {ip}: bytes=56 Sequence=1 ttl=255 time=1 ms\n"
                f"    Reply from {ip}: bytes=56 Sequence=2 ttl=255 time=1 ms\n"
                f"  --- {ip} ping statistics ---\n"
                f"    2 packet(s) transmitted, 2 packet(s) received, 0.00% packet loss"
            )
        return (
            f"  PING {ip}: 56 data bytes (Simulated Lab)\n"
            f"    Reply from {ip}: bytes=56 Sequence=1 ttl=64 time=2 ms\n"
            f"    2 packet(s) transmitted, 2 packet(s) received, 0.00% packet loss"
        )

    def _handle_dir(self) -> str:
        lines = ["Directory of flash:/", "  AR2220E-V200R009C00SPC500.cc  (206,779,264 bytes)"]
        for fn in self.state["saved_files"]:
            lines.append(f"  {fn:<32} (saved configuration)")
        return "\n".join(lines)

    def _help(self, line: str) -> str:
        helps = {
            "user": "User View commands:\n  system-view              Enter system configuration view\n  clock timezone / datetime  Set time zone and clock\n  reset saved-configuration  Clear saved startup config\n  reboot                   Restart virtual AR2220E\n  save [file.cfg]          Save running configuration to flash\n  display <...>            Show device/config status\n  dir                      List flash:/ files",
            "system": "System View commands:\n  sysname <name>           Set hostname\n  undo telnet/http/http secure-server enable\n  header login information # ... #\n  user-interface console 0 | vty 0 4\n  acl number <2000-3999>   Configure Basic/Advanced ACL\n  rsa local-key-pair create  Generate RSA key pair\n  aaa                      Enter AAA local-user view\n  stelnet server enable    Enable SSHv2 server\n  ssh user <name> ...      Configure SSH user\n  interface GigabitEthernet0/0/0|1|1.10|1.20|1.30|2\n  dhcp enable / ip pool <name>\n  ip route-static / dns resolve / dns server\n  firewall zone <name> | firewall interzone <z1> <z2>\n  anti-attack ... / firewall defend ...\n  info-center ... / ntp-service unicast-server <ip>",
            "interface": "Interface commands:\n  description <text>       combo-port copper|fiber|auto\n  dot1q termination vid <n>  arp broadcast enable\n  ip address <ip> <mask>   undo shutdown | shutdown\n  dhcp select global       zone <trust|dmz|untrust>\n  nat outbound <acl>       nat server protocol tcp global current-interface <p> inside <ip> <p>\n  traffic-filter inbound acl <num>  quit",
            "acl": "ACL View commands:\n  description <text>\n  rule <num> permit|deny <proto> source <ip> <wc> [destination ...] [destination-port eq <port>]\n  undo rule <num>  |  quit",
            "pool": "IP Pool commands:\n  gateway-list <ip>   network <ip> mask <mask>\n  excluded-ip-address <start> <end>\n  dns-list <ip1> [ip2]   lease day <d> hour <h> minute <m>  |  quit",
            "aaa": "AAA View commands:\n  local-user <name> password cipher <pwd>\n  local-user <name> privilege level <0-15>\n  local-user <name> service-type ssh  |  quit",
            "ui_con": "Console 0 commands:\n  authentication-mode password\n  set authentication password cipher [pwd]\n  idle-timeout <min> <sec>  |  quit",
            "ui_vty": "VTY 0 4 commands:\n  acl <num> inbound   authentication-mode aaa\n  protocol inbound ssh   idle-timeout <min> <sec>  |  quit",
            "zone": "Firewall Zone commands:\n  priority <0-100>   add interface <ifname>  |  quit",
            "interzone": "Firewall Interzone commands:\n  firewall enable   packet-filter <acl> outbound|inbound  |  quit",
        }
        return helps.get(self.view, "Type 'quit' to return.")

    def render_running_config(self) -> str:
        s = self.state
        out = ["[V200R009C00SPC500]", "#", f" sysname {s['sysname']}"]
        if s["banner"]:
            out.append(f' header login information "\n{s["banner"]}\n"')
        out.append(f" clock timezone {s['timezone']['name']} add {s['timezone']['offset']}")
        out.append("#")
        if s["dns_resolve"]:
            out.append(" dns resolve")
        for d in s["dns_servers"]:
            out.append(f" dns server {d}")
        if s["dhcp_enabled"]:
            out.append(" dhcp enable")
        out.append("#")
        for num, a in sorted(s["acls"].items(), key=lambda x: int(x[0])):
            out.append(f"acl number {num}")
            if a["description"]:
                out.append(f" description {a['description']}")
            for rn, rb in sorted(a["rules"].items(), key=lambda x: int(x[0])):
                out.append(f" rule {rn} {rb}")
        out.append("#")
        for pname, p in s["ip_pools"].items():
            out.append(f"ip pool {pname}")
            if p["gateway"]:
                out.append(f" gateway-list {p['gateway']}")
            if p["network"]:
                out.append(f" network {p['network']} mask {p['mask']}")
            for a, b in p["excluded"]:
                out.append(f" excluded-ip-address {a} {b}")
            le = p["lease"]
            out.append(f" lease day {le['day']} hour {le['hour']} minute {le['minute']}")
            if p["dns"]:
                out.append(f" dns-list {' '.join(p['dns'])}")
        out.append("#\naaa")
        for u, info in s["aaa_users"].items():
            out.append(f" local-user {u} password irreversible-cipher ******")
            out.append(f" local-user {u} privilege level {info['privilege']}")
            if info["services"]:
                out.append(f" local-user {u} service-type {' '.join(info['services'])}")
        out.append("#")
        for z, zi in s["zones"].items():
            if z != "local":
                out.append(f"firewall zone {z}\n priority {zi['priority']}")
        for iz in s["interzones"].values():
            out.append(f"firewall interzone {iz['z1']} {iz['z2']}")
            if iz["firewall_enable"]:
                out.append(" firewall enable")
            if iz["outbound_acl"]:
                out.append(f" packet-filter {iz['outbound_acl']} outbound")
            if iz["inbound_acl"]:
                out.append(f" packet-filter {iz['inbound_acl']} inbound")
        for k, v in s["anti_attack"].items():
            if v:
                out.append(f"anti-attack {'enable' if k == 'enable' else k + ' enable'}")
        for k, v in s["firewall_defend"].items():
            if v:
                out.append(f"firewall defend {k} enable")
        out.append("#")
        for name, d in sorted(s["interfaces"].items()):
            out.append(f"interface {name}")
            if d.get("description"):
                out.append(f" description {d['description']}")
            if d.get("combo_port") and d["combo_port"] != "auto":
                out.append(f" combo-port {d['combo_port']}")
            if d.get("dot1q_vid"):
                out.append(f" dot1q termination vid {d['dot1q_vid']}")
            if d.get("ip"):
                out.append(f" ip address {d['ip']} {d['mask']}")
            if d.get("arp_broadcast"):
                out.append(" arp broadcast enable")
            if d.get("dhcp_select"):
                out.append(f" dhcp select {d['dhcp_select']}")
            if d.get("zone"):
                out.append(f" zone {d['zone']}")
            if d.get("nat_outbound"):
                out.append(f" nat outbound {d['nat_outbound']}")
            for ns in d.get("nat_servers", []):
                out.append(f" nat server protocol {ns['protocol']} global {ns['global']} {ns['global_port']} inside {ns['inside_ip']} {ns['inside_port']}")
            if d.get("traffic_filter_in"):
                out.append(f" traffic-filter inbound acl {d['traffic_filter_in']}")
        out.append("#")
        if s["info_center"]["enabled"]:
            out.append("info-center enable")
        if s["info_center"]["loghost"]:
            out.append(f"info-center loghost {s['info_center']['loghost']}")
        if s["info_center"]["source_if"]:
            out.append(f"info-center loghost source {s['info_center']['source_if']}")
        if s["info_center"]["log_level"]:
            out.append(f"info-center source default channel loghost log level {s['info_center']['log_level']}")
        if s["ntp_server"]:
            out.append(f"ntp-service unicast-server {s['ntp_server']}")
        if s["stelnet_enabled"]:
            out.append("stelnet server enable")
        if not s["telnet_enabled"]:
            out.append("undo telnet server enable")
        if not s["http_enabled"]:
            out.append("undo http server enable")
        if not s["https_enabled"]:
            out.append("undo http secure-server enable")
        for r in s["static_routes"]:
            out.append(f"ip route-static {r['dest']} {r['mask']} {r['nexthop']}")
        out.append("#")
        out.append("user-interface con 0")
        if s["console"]["auth_mode"] != "none":
            out.append(f" authentication-mode {s['console']['auth_mode']}")
        if s["console"]["password"]:
            out.append(" set authentication password cipher ******")
        out.append(f" idle-timeout {s['console']['idle_min']} {s['console']['idle_sec']}")
        out.append("user-interface vty 0 4")
        if s["vty"]["acl_inbound"]:
            out.append(f" acl {s['vty']['acl_inbound']} inbound")
        if s["vty"]["auth_mode"] != "none":
            out.append(f" authentication-mode {s['vty']['auth_mode']}")
        out.append(f" protocol inbound {s['vty']['protocol_inbound']}")
        out.append(f" idle-timeout {s['vty']['idle_min']} {s['vty']['idle_sec']}")
        out.append("#\nreturn")
        return "\n".join(out)
