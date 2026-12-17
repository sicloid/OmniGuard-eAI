# Ders sunumu — IoT Botnet Tespitinde Makine Öğrenmesi Modellerinin Veri Setleri Arası Genellenebilirliği

Şükrü Biçer · Yapay Zekâ dersi · 17 Aralık 2026

Windows'ta Python 3.12+ ile çalışır; Docker, Linux, root veya veri seti gerekmez.

## Sunumda kullanılacaklar

| Dosya | Ne işe yarar |
|---|---|
| `Sukru_Bicer_IoT_Botnet_Sunum.pptx` | 5 dakikalık, 7 slaytlık sunum (konuşmacı notları içinde, süreleriyle) |
| `gorsel_demo.py` → `demo.html` | Gösterişli tarayıcı demosu (sunumun sonunda) |
| `demo.py` | Aynı senaryonun terminal sürümü + ölçülmüş sonuçlar (yedek) |
| `LITERATUR.md` | 26 doğrulanmış kaynak ve sentez (rapor için) |
| `gorseller/` | Gemini ile üretilmiş slayt görselleri |

### Demo

```powershell
python ders\gorsel_demo.py
```

Tarayıcı açılır → **▶ Başlat**. Yaklaşık 40 saniye sürer: 4 IoT cihazı normal trafik gönderir;
kamera önce tek bir sıçrama yapar (ŞÜPHELİ ama karantina yok — tek alarm yanlış alarm olabilir),
sonra Mirai benzeri tarama başlar → 2 ardışık anormal pencere → KARANTİNA, kırmızı paketler ağ
geçidinde durur → 300 sn sonra trafik kendiliğinden açılır. Python olmayan bir bilgisayarda
`demo.html` dosyasına çift tıklamak da yeterlidir.

Kararları projenin gerçek özellik çıkarıcısı (`core/features.py`) ve karar politikası
(`gateway/policy.py`) verir; model skoru ve güvenlik duvarı demoda simüle edilir.

### 5 dakikalık akış

1. **Başlık (20 sn):** Bir veri setinde öğrenen model başka ağda çalışır mı?
2. **Neden bu soru (40 sn):** Literatürde %99, sahada belirsiz.
3. **Ne yaptım, neden (60 sn):** IoT-23 → 14 davranış özelliği → Random Forest → görülmemiş veride sınama.
4. **Kendi verisinde (30 sn):** F1 0,97 · Precision 0,998 · Recall 0,945 · Accuracy %95.
5. **Veri seti değişince (60 sn):** Görülmemiş Mirai %0 yakalama; başka veri setinde %22, Pi'de %75 yanlış alarm.
6. **Literatür ve sonuç (40 sn):** Literatür de aynı yönde; tek skor sahada garanti değil.
7. **Canlı demo (60 sn).**

---

## Ayrıntılı içerik (rapor ve sorular için)
### Hocanın 8 başlığına göre ayrıntılar

### 1. Başlık
IoT Botnet Tespitinde Makine Öğrenmesi Modellerinin Veri Setleri Arası Genellenebilirliği
- Şükrü Biçer — Yapay Zekâ dersi proje sunumu
- Bireysel proje

### 2. Araştırma sorusu ve amaç
- IoT cihazları Mirai, Okiru, Torii gibi botnetlerin birincil hedefi
- Literatürde tek veri seti içinde %99'a yakın doğruluklar raporlanıyor
- **Araştırma sorusu:** Bir IoT veri setinde eğitilen ML modeli, hiç görmediği cihaz,
  yakalama ve veri setlerinde aynı başarıyı koruyabilir mi?
- Amaç: modeli eğitimdeki veri setinin dışında (IoT-23 → görülmemiş IoT-23 → CICIoT2023
  → gerçek Raspberry Pi trafiği) dürüstçe ölçmek

### 3. Literatür taraması (bkz. LITERATUR.md)
- Veri seti çalışmaları: IoT-23, CICIoT2023, N-BaIoT, Bot-IoT, TON_IoT
- Tek veri seti içinde RF/XGBoost/DL ile %95–99+ doğruluk raporları
- Veri setleri arası değerlendirmelerde belirgin düşüş ve özellik/etiket uyumsuzluğu
- ML güvenlik çalışmalarında sızıntı ve rastgele bölme hataları

### 4. Kullanılan algoritmalar ve neden
- **Random Forest (ana model):** tablo verisinde güçlü, ölçek gerektirmez, hızlı çıkarım
  (x86'da ~40 ms), Raspberry Pi'de çalışabilir, özellik önemleri yorumlanabilir
- **ExtraTrees (aday):** daha rastgele bölmeler → daha az aşırı öğrenme, daha iyi genelleme beklentisi
- **Isolation Forest (karşılaştırma):** etiketsiz anomali tespiti
- **Kural tabanlı temel model:** tek özellik + eşik (paket sayısı); RF bundan iyi olmalı

### 5. Veri seti
- **IoT-23** (Stratosphere Lab, CTU): 6 ham PCAP yakalaması — 3 benign honeypot (4-1, 5-1, 7-1),
  3 kötücül (3-1, 8-1, 34-1); etiketler Zeek bağlantı kayıtlarından
- 5 saniyelik cihaz pencereleri: **41.334 kötücül + 15.590 benign = 56.924 pencere**
  (%72.6 / %27.4 — sınıf dengesiz → `class_weight="balanced"`)
- 14 davranış özelliği: paket sayısı, bayt toplamı/ortalama/standart sapma, benzersiz hedef IP/port,
  en sık hedefin payı, TCP/UDP/ICMP oranı, sadece-SYN, RST, portsuz pay, aktif süre
- **Dış kaynak CICIoT2023:** 116 GB ham PCAP, 59 cihaz, 322.393 benign pencere
  (48 cihaz geliştirme / 11 cihaz tek seferlik test)
- **Raspberry Pi 5:** 328 yeni, gerçek benign pencere

Not: Örnek yakalamalar — 3-1: 491.301 IP paketi, 36 saat; 34-1: 228.469 paket, 24 saat;
5-1 (benign): 397.061 paket, 5.5 saat. Ham veriler 116 GB+ olduğu için repo dışında tutuluyor.

### 6. Model seçimi ve hiperparametreler
- **Bölme:** rastgele satır değil, yakalama (cihaz) bazında ayrık train/validation/test
  — aynı cihaz hem eğitimde hem testte olursa sonuç şişer
- **Random Forest:** `n_estimators=200`, `max_depth=None`, `min_samples_leaf=1`,
  `class_weight="balanced"`, `random_state=1`
- **Eşik seçimi:** %1 pencere-FPR bütçesinde en yüksek recall → eşik **0.9799**
  (varsayılan 0.5'te FPR %40 idi)
- **ExtraTrees adayı:** `n_estimators=128`, `max_depth=12`, `min_samples_leaf=10`, `class_weight="balanced"`
- **Ağaç sayısı taraması:** 10, 25, 50, 100, 200 ağaç; **karar politikası:** N=2 ardışık anomali, 300 sn karantina

### 7. Deneysel sonuçlar (1) — IoT-23 doğrulama
RF, seed 1, eşik 0.9799, 10.741 doğrulama penceresi (TP 8.211, FN 475, FP 14, TN 2.041):

| Metrik | Değer |
|---|---|
| Accuracy | 0.9545 |
| Precision | 0.9983 |
| Recall | 0.9453 |
| F1-Score | 0.9711 |
| PR-AUC (Average Precision) | 0.9975 |
| FPR | 0.0068 |

Not: ROC-AUC dondurulmuş raporlarda kayıtlı değil; sınıflar dengesiz olduğu için PR-AUC raporlandı.
ExtraTrees adayı: en kötü seed doğrulama recall %99.16, ortalama %99.60 (FPR bütçesi her seed'de sağlandı).

### 8. Deneysel sonuçlar (2) — veri seti dışına çıkınca
**Yakalama (recall) düşüşü — aynı RF:**
- Seed 1 doğrulama: %94.5 → aynı modelin test bölümü: %41.2
- Farklı bölmelerle (seed 2, 3) doğrulama: %27 ve %86 — sonuç bölmeye çok bağlı
- Görülmemiş yakalamalar: Mirai 48-1 **%0**, Okiru 36-1 **%0**, Torii 20-1 **%1.53**

**Benign trafikte yanlış alarm (FPR):**
- IoT-23 doğrulama: %0.68
- CICIoT2023 geliştirme (48 cihaz): **%19.55**, 1.710 yanlış karantina
- CICIoT2023 test (11 cihaz): **%21.97**, 532 yanlış karantina
- Raspberry Pi 5: **%75.00**, 10 yanlış karantina, 2.980 sn engelleme

**RF vs ExtraTrees:**

| | Random Forest | ExtraTrees |
|---|---|---|
| CICIoT benign FPR | %19.55 | %0.957 |
| Pi yanlış karantina | 10 | 0 |
| CICIoT Backdoor yakalama | %25.56 | %6.41 |

Not: Tek veri setinde eğitim seed'ine göre FPR 0.0001 ile 0.80 arasında değişti —
model saldırıyı değil, eğitimdeki benign cihazın alışkanlıklarını öğreniyor.

### 9. Literatürle karşılaştırma (bkz. LITERATUR.md)
- Literatür: tek veri seti içinde %99+ → bizim doğrulama sonucumuz da benzer (F1 0.97)
- Ama veri seti/cihaz dışına çıkınca recall %0–1.5'e, FPR %20'ye çıktı
- Bu, veri setleri arası değerlendirme yapan çalışmaların bulgularıyla uyumlu

### 10. Canlı demo
- `python ders\demo.py`
- Normal trafik → tarama → SUSPICIOUS → QUARANTINED → süre dolunca serbest
- Ardından ölçülmüş genellenebilirlik sonuçları

### 11. Genel değerlendirme ve sonuç
- **Araştırma sorusunun yanıtı: Hayır.** Tek veri setinde yüksek başarı, başka veri setine taşınmadı
- Sebep: hacim ağırlıklı özellikler cihaza/ağa bağlı; eşik başka ortama taşınmıyor
- Güçlü yönler: cihaz bazlı bölme, tek seferlik test, hash ile sabitlenmiş sonuçlar, gerçek Pi testi
- Sınırlılıklar: az sayıda benign cihaz (3), CICIoT etiketleri klasör düzeyinde, Pi testi 1 saat
- Gelecek: çok kaynaklı benign veri, ölçekten bağımsız özellikler, yeni holdout

---

## Muhtemel sorular
- **Neden %99 demiyorsun?** O sayı modelin seçildiği doğrulama verisinde; görülmemiş cihaz garantisi değil.
- **Neden RF?** Tablo verisinde güçlü, Pi'de hızlı, yorumlanabilir; derin öğrenme 14 özellikte gereksiz maliyet.
- **Neden accuracy yerine recall/FPR?** Sınıflar dengesiz (%72.6 kötücül); accuracy yanıltır.
- **Neden N=2?** Tek pencerelik benign sıçramalar yanlış karantinaya yol açıyordu.
