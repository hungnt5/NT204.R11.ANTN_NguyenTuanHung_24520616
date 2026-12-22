from alert_manager import to_epoch


class AlertAggregator:
    # Muc 2.2: gom event lap lai theo khoa SID + src_ip + dst_ip.
    # Cua so co dinh tinh tu first_seen cua nhom: event nam trong
    # [first_seen, first_seen + window] duoc cong don, ngoai ra tao nhom moi.

    def __init__(self, window_seconds=60, enabled=True):
        self.window = window_seconds
        self.enabled = enabled
        self.groups = {}

    @staticmethod
    def key(alert):
        return (alert["sid"], alert["src_ip"], alert["dst_ip"])

    def add(self, alert):
        # Tra ve (alert can luu, True neu la nhom moi)
        if not self.enabled:
            return alert, True

        k = self.key(alert)
        group = self.groups.get(k)
        if group is not None and self._in_window(group, alert):
            last = alert["last_seen"]
            if to_epoch(group["last_seen"]) > to_epoch(last):
                last = group["last_seen"]
            updated = dict(group, count=group["count"] + alert["count"], last_seen=last)
            self.groups[k] = updated
            return updated, False

        self._expire(alert)
        self.groups[k] = alert
        return alert, True

    def _expire(self, alert):
        # Bo cac nhom da het cua so de bang khong phinh ra khi chay live lau
        now = to_epoch(alert["first_seen"])
        self.groups = {k: g for k, g in self.groups.items()
                       if now - to_epoch(g["first_seen"]) <= self.window}

    def _in_window(self, group, alert):
        delta = to_epoch(alert["first_seen"]) - to_epoch(group["first_seen"])
        return 0 <= delta <= self.window
