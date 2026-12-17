"""Tarayicida animasyonlu demo. Calistir: python ders\\gorsel_demo.py

Kararlari gercek proje kodu verir (core.features + gateway.policy). Model skoru
acikca SENTETIKTIR (egitilmis model degil); guvenlik duvari animasyonla simule edilir.
"""

import json
import os
import random
import sys
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from core.features import FEATURE_ORDER, extract_features  # noqa: E402
from core.schema import Classification, DetectionResult, Direction, PacketTuple  # noqa: E402
from gateway.policy import DevicePolicy  # noqa: E402

random.seed(42)
T0 = 1_700_000_000
THRESHOLD = 0.5
DEVICES = [
    ("kamera", "Akıllı Kamera", "10.0.0.23", "📷"),
    ("termostat", "Termostat", "10.0.0.31", "🌡️"),
    ("ampul", "Akıllı Ampul", "10.0.0.42", "💡"),
    ("tv", "Akıllı TV", "10.0.0.57", "📺"),
]
# Kamerada senaryo: tek seferlik sicrama (yanlis alarm korumasi) sonra Mirai taramasi
INFECTED = {"kamera": {4: "scan", 7: "scan", 8: "scan", 9: "scan", 10: "scan"}}
WINDOWS = 12
SERVERS = {"kamera": "93.184.216.34", "termostat": "34.120.5.9", "ampul": "52.28.14.3",
           "tv": "142.250.74.46"}


def packets(dev, ip, start, kind):
    if kind == "scan":
        return [PacketTuple(start + i * 0.03, dev, None, ip, 40000 + i,
                            f"{random.randint(11, 220)}.{random.randint(0, 255)}."
                            f"{random.randint(0, 255)}.{random.randint(1, 254)}",
                            random.choice((23, 2323)), 6, 0x02, 60, Direction.EGRESS)
                for i in range(150)]
    n = random.randint(8, 20)
    return [PacketTuple(start + i * (4.5 / n), dev, None, ip, 50000, SERVERS[dev], 443, 6, 0x18,
                        random.randint(200, 1400), Direction.EGRESS) for i in range(n)]


def score(f):
    """SENTETIK skor: hedef IP cesitliligi + sadece-SYN orani."""
    return round(min(1.0, 0.5 * f["uniq_dst_ip"] / f["pkt_count"] + 0.5 * f["syn_only_share"]), 2)


def simulate():
    policies = {d: DevicePolicy(d, n=2, lease_seconds=300, max_lease=600) for d, *_ in DEVICES}
    steps = []
    for k in range(WINDOWS):
        start = T0 + k * 5
        step = {"t": k * 5, "devices": {}, "events": []}
        for dev, _, ip, _ in DEVICES:
            kind = INFECTED.get(dev, {}).get(k, "normal")
            vec = extract_features(dev, start, packets(dev, ip, start, kind))
            f = dict(zip(FEATURE_ORDER, vec.values, strict=True))
            s = score(f)
            cls = Classification.ANOMALOUS if s >= THRESHOLD else Classification.NORMAL
            res = DetectionResult(dev, start, "DEMO-SENTETIK", "0.1", s, cls, THRESHOLD)
            for ev in policies[dev].observe(res, now=start + 5.1, mono=k * 5 + 5.1):
                step["events"].append({"dev": dev, "from": str(ev.previous_state),
                                       "to": str(ev.new_state), "reason": ev.reason})
            step["devices"][dev] = {"kind": kind, "score": s, "state": str(policies[dev].state),
                                    "pkts": int(f["pkt_count"]), "ips": int(f["uniq_dst_ip"]),
                                    "syn": round(f["syn_only_share"], 2)}
        steps.append(step)
    # 300 sn karantina suresi dolar (zaman hizlandirilir)
    end = {"t": "+300", "devices": {}, "events": [], "expiry": True}
    for dev, *_ in DEVICES:
        for ev in policies[dev].tick(now=T0 + 400, mono=400.0):
            end["events"].append({"dev": dev, "from": str(ev.previous_state),
                                  "to": str(ev.new_state), "reason": ev.reason})
        end["devices"][dev] = {"kind": "normal", "score": 0, "state": str(policies[dev].state),
                               "pkts": 0, "ips": 0, "syn": 0}
    steps.append(end)
    return steps


def main():
    data = {"devices": [{"id": d, "name": n, "ip": ip, "icon": i} for d, n, ip, i in DEVICES],
            "steps": simulate()}
    with open(os.path.join(HERE, "demo_sablon.html"), encoding="utf-8") as fh:
        html = fh.read().replace("/*DATA*/null", json.dumps(data, ensure_ascii=False))
    out = os.path.join(HERE, "demo.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print("Demo hazir:", out)
    if "--no-open" not in sys.argv:
        webbrowser.open("file:///" + out.replace("\\", "/"))


if __name__ == "__main__":
    main()
