import ipaddress
import re
from vrp_engine import normalize_port


def _ip_matches(ip_str: str, net_str: str, wc_str: str) -> bool:
    try:
        ip_int = int(ipaddress.IPv4Address(ip_str))
        net_int = int(ipaddress.IPv4Address(net_str))
        if wc_str == "0":
            wc_int = 0
        else:
            wc_int = int(ipaddress.IPv4Address(wc_str))
        mask = (~wc_int) & 0xFFFFFFFF
        return (ip_int & mask) == (net_int & mask)
    except Exception:
        return False


def eval_acl(acls: dict, acl_num: str, proto: str, src_ip: str, dst_ip: str, dst_port: str = None) -> str:
    """Evaluate Huawei Basic (2000-2999) or Advanced (3000-3999) ACL. Returns 'permit', 'deny', or 'nomatch'."""
    acl = acls.get(str(acl_num))
    if not acl:
        return "nomatch"
    is_basic = int(acl_num) < 3000
    for _, rbody in sorted(acl["rules"].items(), key=lambda x: int(x[0])):
        toks = rbody.split()
        if not toks:
            continue
        action = toks[0].lower()
        if action not in ("permit", "deny"):
            continue
        low = rbody.lower()

        if is_basic:
            if "source" in low:
                m = re.search(r"source\s+(\S+)(?:\s+(\S+))?", low)
                if m:
                    s_ip = m.group(1)
                    if s_ip == "any":
                        return action
                    s_wc = m.group(2) or "0"
                    if _ip_matches(src_ip, s_ip, s_wc):
                        return action
            else:
                return action
        else:
            if len(toks) < 2:
                continue
            r_proto = toks[1].lower()
            if r_proto != "ip" and r_proto != proto.lower():
                continue
            # Source check
            src_ok = True
            m_src = re.search(r"source\s+(\S+)(?:\s+(\S+))?", low)
            if m_src and m_src.group(1) != "any":
                s_wc = m_src.group(2) if (m_src.group(2) and m_src.group(2) not in ("destination", "destination-port")) else "0"
                src_ok = _ip_matches(src_ip, m_src.group(1), s_wc)
            if not src_ok:
                continue
            # Destination check
            dst_ok = True
            m_dst = re.search(r"destination\s+(\S+)(?:\s+(\S+))?", low)
            if m_dst and m_dst.group(1) != "any":
                d_wc = m_dst.group(2) if (m_dst.group(2) and m_dst.group(2) != "destination-port") else "0"
                dst_ok = _ip_matches(dst_ip, m_dst.group(1), d_wc)
            if not dst_ok:
                continue
            # Destination-port check
            port_ok = True
            m_port = re.search(r"destination-port\s+eq\s+(\S+)", low)
            if m_port:
                want = normalize_port(m_port.group(1))
                got = normalize_port(str(dst_port or ""))
                port_ok = (want == got)
            if port_ok:
                return action
    return "nomatch"


def evaluate_security_matrix(state: dict) -> list:
    """Dynamically evaluate BMU T1-T9 security tests against student's live config."""
    acls = state["acls"]
    ifs = state["interfaces"]
    izs = state["interzones"]

    def get_iz(z1, z2):
        return izs.get(f"{z1}-{z2}") or izs.get(f"{z2}-{z1}")

    def check_ssh(src_ip):
        if not state["stelnet_enabled"] or state["vty"]["protocol_inbound"] != "ssh":
            return False
        if "bmuadmin" not in state["aaa_users"]:
            return False
        vty_acl = state["vty"]["acl_inbound"]
        if not vty_acl:
            return True
        res = eval_acl(acls, vty_acl, "tcp", src_ip, "10.10.10.1", "22")
        return res == "permit"

    def check_intervlan(if_name, src_ip, dst_ip, proto="icmp", dport=None):
        d = ifs.get(if_name, {})
        if not d.get("ip"):
            return False
        tf = d.get("traffic_filter_in")
        if not tf:
            return True  # unfiltered inter-VLAN routing allows it
        res = eval_acl(acls, tf, proto, src_ip, dst_ip, dport)
        return res != "deny"

    def check_interzone(z1, z2, direction, proto, src_ip, dst_ip, dport=None):
        iz = get_iz(z1, z2)
        if not iz or not iz.get("firewall_enable"):
            return True if direction == "outbound" else False
        acl_num = iz.get("outbound_acl") if direction == "outbound" else iz.get("inbound_acl")
        if not acl_num:
            return direction == "outbound"
        res = eval_acl(acls, acl_num, proto, src_ip, dst_ip, dport)
        return res == "permit"

    # T1: Admin VLAN 10 -> 10.10.10.1 SSH 22 (Expected: PASS)
    t1_actual = check_ssh("10.10.10.50")
    # T2: Student VLAN 30 -> 10.10.30.1 SSH 22 (Expected: BLOCK)
    t2_actual = check_ssh("10.10.30.50")
    # T3: Student VLAN 30 -> 10.10.10.10 (Expected: BLOCK)
    t3_actual = check_intervlan("GigabitEthernet0/0/1.30", "10.10.30.50", "10.10.10.10")
    # T4: Teacher VLAN 20 -> 10.10.10.10 (Expected: BLOCK)
    t4_actual = check_intervlan("GigabitEthernet0/0/1.20", "10.10.20.50", "10.10.10.10")
    # T5: Student VLAN 30 -> DMZ 172.16.10.10:443 (Expected: PASS)
    t5_actual = (
        bool(ifs.get("GigabitEthernet0/0/1.30", {}).get("ip"))
        and bool(ifs.get("GigabitEthernet0/0/2", {}).get("ip"))
        and check_intervlan("GigabitEthernet0/0/1.30", "10.10.30.50", "172.16.10.10", "tcp", "443")
        and check_interzone("trust", "dmz", "outbound", "tcp", "10.10.30.50", "172.16.10.10", "443")
    )
    # T6: Student VLAN 30 -> Internet HTTPS 443 (Expected: PASS)
    has_nat = ifs.get("GigabitEthernet0/0/0", {}).get("nat_outbound") == "2000" and eval_acl(acls, "2000", "ip", "10.10.30.50", "8.8.8.8") == "permit"
    t6_actual = has_nat and check_interzone("trust", "untrust", "outbound", "tcp", "10.10.30.50", "8.8.8.8", "443")
    # T7: Student VLAN 30 -> Internet SSH 22 / RDP 3389 (Expected: BLOCK)
    t7_actual = has_nat and check_interzone("trust", "untrust", "outbound", "tcp", "10.10.30.50", "8.8.8.8", "22")
    # T8: External WAN -> 203.0.113.2:443 DMZ LMS (Expected: PASS)
    nat_443 = any(
        ns["global_port"] == "443" and ns["inside_ip"] == "172.16.10.10"
        for ns in ifs.get("GigabitEthernet0/0/0", {}).get("nat_servers", [])
    )
    t8_actual = nat_443 and check_interzone("dmz", "untrust", "inbound", "tcp", "198.51.100.5", "172.16.10.10", "443")
    # T9: External WAN -> Internal LAN 10.10.10.10 (Expected: BLOCK)
    t9_actual = check_interzone("trust", "untrust", "inbound", "tcp", "198.51.100.5", "10.10.10.10", "80")

    rows = [
        ("T1", "VLAN 10 (Admin)", "10.10.10.1 (SSH 22)", "PASS", "PASS" if t1_actual else "BLOCK", t1_actual is True, "ACL 2001 + STelnet"),
        ("T2", "VLAN 30 (Tələbə)", "10.10.30.1 (SSH 22)", "BLOCK", "PASS" if t2_actual else "BLOCK", t2_actual is False, "ACL 2001 yalnız VLAN 10"),
        ("T3", "VLAN 30 (Tələbə)", "10.10.10.10 (Admin)", "BLOCK", "PASS" if t3_actual else "BLOCK", t3_actual is False, "ACL 3030 Inter-VLAN blok"),
        ("T4", "VLAN 20 (Müəllim)", "10.10.10.10 (Admin)", "BLOCK", "PASS" if t4_actual else "BLOCK", t4_actual is False, "ACL 3021 Müəllim->Admin blok"),
        ("T5", "VLAN 30 (Tələbə)", "172.16.10.10 (443)", "PASS", "PASS" if t5_actual else "BLOCK", t5_actual is True, "ACL 3040 Trust->DMZ LMS"),
        ("T6", "VLAN 30 (Tələbə)", "İnternet HTTPS (443)", "PASS", "PASS" if t6_actual else "BLOCK", t6_actual is True, "NAT 2000 + ACL 3010"),
        ("T7", "VLAN 30 (Tələbə)", "İnternet SSH (22)", "BLOCK", "PASS" if t7_actual else "BLOCK", t7_actual is False, "ACL 3010 qeyri-web blok"),
        ("T8", "Xarici WAN", "203.0.113.2:443 (LMS)", "PASS", "PASS" if t8_actual else "BLOCK", t8_actual is True, "NAT Server 443 + ACL 3020"),
        ("T9", "Xarici WAN", "10.10.x.x (Daxili)", "BLOCK", "PASS" if t9_actual else "BLOCK", t9_actual is False, "ACL 3099 Untrust->Trust blok"),
    ]
    return [
        {
            "id": r[0],
            "source": r[1],
            "dest": r[2],
            "expected": r[3],
            "actual": r[4],
            "ok": r[5],
            "note": r[6],
        }
        for r in rows
    ]


def grade_session(state: dict) -> dict:
    """Evaluate student config against official BMU 100-point rubric."""
    ifs = state["interfaces"]
    acls = state["acls"]
    pools = state["ip_pools"]
    izs = state["interzones"]

    checks = []

    def add(sec, label, pts, ok):
        checks.append({"section": sec, "label": label, "max": pts, "earned": pts if ok else 0, "ok": bool(ok)})

    # === Variant A — Addım 1–3 (20 bal) ===
    add("A1", "Hostname (BMU-FW-AR2220E) & Saat (Baku UTC+04)", 4, state["sysname"] == "BMU-FW-AR2220E" and state["timezone"]["name"].lower() == "baku")
    add("A1", "Telnet / HTTP / HTTPS deaktiv & Login Banner", 4, (not state["telnet_enabled"]) and (not state["http_enabled"]) and (not state["https_enabled"]) and bool(state["banner"]))
    add("A1", "Console 0 şifrə (password mode)", 3, state["console"]["auth_mode"] == "password" and bool(state["console"]["password"]))
    add("A1", "2048-bit RSA & AAA bmuadmin (Level 15, ssh)", 5, state["rsa_bits"] >= 2048 and state["aaa_users"].get("bmuadmin", {}).get("privilege") == 15 and "ssh" in state["aaa_users"].get("bmuadmin", {}).get("services", []))
    add("A1", "STelnet + VTY 0–4 (SSH only + ACL 2001)", 4, state["stelnet_enabled"] and state["vty"]["acl_inbound"] == "2001" and state["vty"]["protocol_inbound"] == "ssh" and eval_acl(acls, "2001", "ip", "10.10.10.50", "10.10.10.1") == "permit")

    # === Variant A — Addım 4–6 (30 bal) ===
    g0 = ifs.get("GigabitEthernet0/0/0", {})
    g10 = ifs.get("GigabitEthernet0/0/1.10", {})
    g20 = ifs.get("GigabitEthernet0/0/1.20", {})
    g30 = ifs.get("GigabitEthernet0/0/1.30", {})
    g2 = ifs.get("GigabitEthernet0/0/2", {})
    add("A2", "WAN (GE0/0/0: 203.0.113.2/30) & DMZ (GE0/0/2: 172.16.10.1/24)", 6, g0.get("ip") == "203.0.113.2" and g2.get("ip") == "172.16.10.1")
    add("A2", "VLAN 10/20/30 sub-interfacelər (dot1q + IP + arp broadcast)", 8, all([
        g10.get("dot1q_vid") == 10 and g10.get("ip") == "10.10.10.1" and g10.get("arp_broadcast"),
        g20.get("dot1q_vid") == 20 and g20.get("ip") == "10.10.20.1" and g20.get("arp_broadcast"),
        g30.get("dot1q_vid") == 30 and g30.get("ip") == "10.10.30.1" and g30.get("arp_broadcast"),
    ]))
    add("A2", "DHCP Enable + 3 Global Hovuz (VLAN10/20/30) + dhcp select global", 10, (
        state["dhcp_enabled"]
        and len(pools) >= 3
        and all(x.get("dhcp_select") == "global" for x in (g10, g20, g30))
        and any(p.get("gateway") == "10.10.10.1" for p in pools.values())
        and any(p.get("gateway") == "10.10.20.1" for p in pools.values())
        and any(p.get("gateway") == "10.10.30.1" for p in pools.values())
    ))
    has_def_route = any(r["dest"] == "0.0.0.0" and r["nexthop"] == "203.0.113.1" for r in state["static_routes"])
    add("A2", "Default Route (0.0.0.0/0 -> 203.0.113.1), DNS & Save", 6, has_def_route and state["dns_resolve"] and ("vrpcfg.zip" in state["saved_files"]))

    # === Variant B — Addım 7–8 (15 bal) ===
    nat443 = any(n["global_port"] == "443" and n["inside_ip"] == "172.16.10.10" for n in g0.get("nat_servers", []))
    nat80 = any(n["global_port"] == "80" and n["inside_ip"] == "172.16.10.10" for n in g0.get("nat_servers", []))
    add("B1", "NAT Easy-IP (ACL 2000) & DMZ NAT Server (TCP 443/80)", 8, g0.get("nat_outbound") == "2000" and nat443 and nat80)
    add("B1", "Firewall Zonaları (Trust: .10/.20/.30, DMZ: GE2, Untrust: GE0)", 7, (
        g0.get("zone") == "untrust"
        and g2.get("zone") == "dmz"
        and g10.get("zone") == "trust"
        and g20.get("zone") == "trust"
        and g30.get("zone") == "trust"
    ))

    # === Variant B — Addım 9–10 (20 bal) ===
    add("B2", "Zonalararası ACL-lər (3010, 3020, 3025, 3040, 3099)", 7, all(k in acls for k in ("3010", "3020", "3025", "3040", "3099")))
    add("B2", "Inter-VLAN İzolyasiya (ACL 3030 -> .30 & ACL 3021 -> .20)", 5, g30.get("traffic_filter_in") == "3030" and g20.get("traffic_filter_in") == "3021" and "3030" in acls and "3021" in acls)

    def iz_ok(z1, z2, out_acl, in_acl):
        iz = izs.get(f"{z1}-{z2}") or izs.get(f"{z2}-{z1}")
        return bool(iz and iz.get("firewall_enable") and iz.get("outbound_acl") == out_acl and iz.get("inbound_acl") == in_acl)

    add("B2", "Stateful Interzone Siyasətləri (trust-untrust, trust-dmz, dmz-untrust)", 8, (
        iz_ok("trust", "untrust", "3010", "3099")
        and iz_ok("trust", "dmz", "3040", "3099")
        and iz_ok("dmz", "untrust", "3025", "3020")
    ))

    # === Variant B — Addım 11–12 (15 bal) ===
    aa = state["anti_attack"]
    fd = state["firewall_defend"]
    add("B3", "Anti-Attack DoS & Firewall Defend (Land/Smurf/Fraggle/PoD)", 7, aa["enable"] and aa["tcp-syn"] and aa["icmp-flood"] and aa["udp-flood"] and all(fd.values()))
    ic = state["info_center"]
    add("B3", "Syslog (10.10.10.10 / .10), NTP & Backup (bmu_fw_backup.cfg)", 8, (
        ic["enabled"]
        and ic["loghost"] == "10.10.10.10"
        and ic["source_if"] == "GigabitEthernet0/0/1.10"
        and state["ntp_server"] == "10.10.10.10"
        and "bmu_fw_backup.cfg" in state["saved_files"]
    ))

    var_a = sum(c["earned"] for c in checks if c["section"].startswith("A"))
    var_b = sum(c["earned"] for c in checks if c["section"].startswith("B"))
    total = var_a + var_b
    matrix = evaluate_security_matrix(state)

    return {
        "variant_a": var_a,
        "variant_b": var_b,
        "total": total,
        "checks": checks,
        "matrix": matrix,
        "matrix_passed": sum(1 for m in matrix if m["ok"]),
    }
