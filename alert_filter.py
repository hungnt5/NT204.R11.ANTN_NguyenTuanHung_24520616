from alert_manager import normalize_ip, severity_rank


class AlertFilter:
    # Muc 2.2: loc theo severity, SID (suppress), IP va protocol theo config

    def __init__(self, config):
        cfg = config.get("filter", {})
        self.min_rank = severity_rank(cfg.get("min_severity", "LOW"))
        self.suppressed_sids = {int(s) for s in cfg.get("suppressed_sids", [])}
        # Chuan hoa IP trong config giong Alert Object de so sanh khong bi lech dinh dang
        self.ignore_src = {normalize_ip(ip) for ip in cfg.get("ignore_src_ips", [])}
        self.ignore_dst = {normalize_ip(ip) for ip in cfg.get("ignore_dst_ips", [])}
        # Danh sach rong = cho qua moi protocol
        self.protocols = {p.upper() for p in cfg.get("protocols", [])}

    def check(self, alert):
        # Tra ve (None, None) neu giu lai, nguoc lai (kind, reason)
        if alert["sid"] in self.suppressed_sids:
            return "suppressed", f"sid {alert['sid']} bi suppress trong config"
        if severity_rank(alert["severity"]) < self.min_rank:
            return "filtered", f"severity {alert['severity']} duoi nguong"
        if alert["src_ip"] in self.ignore_src:
            return "filtered", f"src_ip {alert['src_ip']} nam trong ignore list"
        if alert["dst_ip"] in self.ignore_dst:
            return "filtered", f"dst_ip {alert['dst_ip']} nam trong ignore list"
        if self.protocols and alert["protocol"] not in self.protocols:
            return "filtered", f"protocol {alert['protocol']} khong duoc theo doi"
        return None, None
