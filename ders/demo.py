"""OmniGuard eAI - ders icin basit Windows demosu (Docker/Linux/root gerekmez).

Gercek proje kodunu kullanir:
  core.features.extract_features  -> 5 sn pencerede 14 ozellik
  gateway.policy.DevicePolicy     -> N=2 ardisik anomali, 300 sn karantina
Model yerine basit, acikca SENTETIK bir skor fonksiyonu kullanilir;
nftables yerine karantina ekranda simule edilir. Bu bir olcum degildir.

Calistir:  python ders\\demo.py
"""

import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.features import FEATURE_ORDER, extract_features  # noqa: E402
from core.schema import (  # noqa: E402
    Classification,
    DetectionResult,
    DeviceState,
    Direction,
    PacketTuple,
)
from gateway.policy import DevicePolicy  # noqa: E402

os.system("")  # Windows konsolunda ANSI renkleri ac
R, G, Y, C, B, X = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[1m", "\033[0m"
DEVICE = "akilli-kamera-01"
DEVICE_IP = "10.0.0.23"
THRESHOLD = 0.5
DELAY = float(os.environ.get("DEMO_DELAY", "1.2"))
random.seed(7)


def normal_traffic(start):
    """Kamera: tek sunucuya duzenli video yukleme."""
    return [
        PacketTuple(start + i * 0.25, DEVICE, None, DEVICE_IP, 50000, "93.184.216.34", 443,
                    6, 0x18, random.randint(900, 1400), Direction.EGRESS)
        for i in range(18)
    ]


def botnet_traffic(start):
    """Mirai benzeri tarama: cok sayida IP'ye Telnet (23) SYN paketi."""
    return [
        PacketTuple(start + i * 0.03, DEVICE, None, DEVICE_IP, 40000 + i,
                    f"{random.randint(11, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
                    random.choice((23, 2323)), 6, 0x02, 60, Direction.EGRESS)
        for i in range(150)
    ]


def score(f):
    """SENTETIK skor: hedef IP cesitliligi + sadece-SYN orani. Egitilmis model degil."""
    uniq_ip = f["uniq_dst_ip"] / max(f["pkt_count"], 1)
    return round(min(1.0, 0.5 * uniq_ip + 0.5 * f["syn_only_share"]), 2)


def renk(state):
    return {DeviceState.NORMAL: G, DeviceState.SUSPICIOUS: Y, DeviceState.QUARANTINED: R}[state]


def main():
    print(f"{B}{C}=== OmniGuard eAI - IoT botnet tespiti ve karantina demosu ==={X}")
    print(f"Cihaz: {DEVICE} ({DEVICE_IP})   Politika: N=2 ardisik anomali, 300 sn karantina\n")
    policy = DevicePolicy(DEVICE, n=2, lease_seconds=300, max_lease=600)
    senaryo = ["normal", "normal", "botnet", "normal", "botnet", "botnet", "botnet", "normal"]
    firewall = False
    t0 = 1_700_000_000  # 5 sn hizali UTC baslangic
    for k, tur in enumerate(senaryo):
        start = t0 + k * 5
        packets = (botnet_traffic if tur == "botnet" else normal_traffic)(start)
        vec = extract_features(DEVICE, start, packets)
        f = dict(zip(FEATURE_ORDER, vec.values, strict=True))
        s = score(f)
        cls = Classification.ANOMALOUS if s >= THRESHOLD else Classification.NORMAL
        result = DetectionResult(DEVICE, start, "DERS-DEMO-SENTETIK", "0.1", s, cls, THRESHOLD)
        etiket = f"{R}BOTNET taramasi{X}" if tur == "botnet" else f"{G}normal trafik{X}"
        print(f"{B}Pencere {k + 1}{X} [{start - t0:>3}-{start - t0 + 5:>3} sn]  {etiket}")
        print(f"   paket={int(f['pkt_count']):>3}  hedef_ip={int(f['uniq_dst_ip']):>3}  "
              f"hedef_port={int(f['uniq_dst_port'])}  sadece_SYN={f['syn_only_share']:.2f}  "
              f"-> skor {s:.2f} ({'ANOMALI' if cls == Classification.ANOMALOUS else 'NORMAL'})")
        if firewall:
            print(f"   {R}[nftables] cihazin dis TCP/UDP trafigi ENGELLI - paketler dusuruluyor{X}")
        for ev in policy.observe(result, now=start + 5.1, mono=k * 5 + 5.1):
            print(f"   {B}DURUM:{X} {renk(ev.previous_state)}{ev.previous_state}{X} -> "
                  f"{renk(ev.new_state)}{ev.new_state}{X}  ({ev.reason})")
            if ev.new_state == DeviceState.QUARANTINED:
                firewall = True
                print(f"   {R}{B}[nftables] KARANTINA: {DEVICE_IP} dis trafigi 300 sn "
                      f"engellendi (cekirdek zaman asimli){X}")
            print(f"   {C}[telemetri] StateEvent -> MQTT -> PostgreSQL -> Grafana{X}")
        print()
        time.sleep(DELAY)

    print(f"{Y}... 300 saniyelik karantina suresi doluyor ...{X}")
    time.sleep(DELAY)
    for ev in policy.tick(now=t0 + 400, mono=400.0):
        print(f"   {B}DURUM:{X} {renk(ev.previous_state)}{ev.previous_state}{X} -> "
              f"{renk(ev.new_state)}{ev.new_state}{X}  ({ev.reason})")
        print(f"   {G}[nftables] kural cekirdek tarafindan kaldirildi, trafik geri acildi{X}")
    print(f"\n{B}Ozet:{X} tek anomali karantina yapmadi (yanlis alarm korumasi), "
          f"2 ardisik anomali karantinaya aldi, sure dolunca trafik otomatik geri acildi.")
    print(f"{Y}Not: skor fonksiyonu ve guvenlik duvari bu demoda sentetiktir; gercek RF modeli "
          f"ve nftables Linux lab'da (./demo.sh) calisir.{X}")


def bar(pct, color):
    return f"{color}{'#' * max(1 if pct > 0 else 0, round(pct / 2.5))}{X}"


def sonuclar():
    """Projede olculmus GERCEK sonuclar (kaynaklar ders/README.md'de)."""
    print(f"\n{B}{C}=== Veri setleri arasi genellenebilirlik: olculmus sonuclar ==={X}")
    print(f"{B}1) IoT-23 ile egitilen Random Forest - kotucul pencere yakalama orani{X}")
    for ad, pct in [("Dogrulama (model secimi)", 94.5), ("Test bolumu (seed 1)", 41.2),
                    ("Gorulmemis Mirai 48-1", 0.0), ("Gorulmemis Okiru 36-1", 0.0),
                    ("Gorulmemis Torii 20-1", 1.53)]:
        print(f"   {ad:<28}{pct:>6.2f}%  {bar(pct, G)}")
    time.sleep(DELAY)
    print(f"\n{B}2) Ayni model, baska kaynaktaki ZARARSIZ trafik - yanlis alarm orani{X}")
    for ad, pct in [("CICIoT2023 gelistirme (48)", 19.55), ("CICIoT2023 holdout (11)", 21.97),
                    ("Raspberry Pi 5 (328 pencere)", 75.0)]:
        print(f"   {ad:<28}{pct:>6.2f}%  {bar(pct, R)}")
    time.sleep(DELAY)
    print(f"\n{B}3) Daha genel aday model (ExtraTrees) - odunlesim{X}")
    print(f"   {'':<28}{'RF':>8}{'ExtraTrees':>12}")
    for ad, a, b in [("CICIoT benign yanlis alarm", "19.55%", "0.957%"),
                     ("Pi yanlis karantina", "10", "0"),
                     ("Backdoor stres yakalama", "25.56%", "6.41%")]:
        print(f"   {ad:<28}{a:>8}{b:>12}")
    print(f"\n{B}Sonuc:{X} tek veri setindeki yuksek basari baska cihaz/aga tasinmiyor; "
          f"yanlis alarmi dusurmek yakalamayi da dusurdu.")


if __name__ == "__main__":
    main()
    sonuclar()
