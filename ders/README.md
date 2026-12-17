# Ders sunumu — IoT Botnet Tespitinde Makine Öğrenmesi Modellerinin Veri Setleri Arası Genellenebilirliği

Şükrü Biçer · 17 Aralık 2026

Bu klasör, OmniGuard eAI projesinin ders için sadeleştirilmiş halidir.
Docker, Linux, root yetkisi veya veri seti gerektirmez; Windows'ta Python 3.12+ ile çalışır.

```powershell
python ders\demo.py
```

Demo iki bölümden oluşur:
1. **Canlı karar döngüsü:** projenin gerçek özellik çıkarıcısı (`core/features.py`) ve
   karar politikası (`gateway/policy.py`) ile bir akıllı kameranın normal trafikten
   Mirai benzeri taramaya geçişi. Model skoru ve güvenlik duvarı bu demoda sentetiktir.
2. **Genellenebilirlik sonuçları:** projede ölçülmüş gerçek sonuçların özeti
   (kaynak: `docs/METHODOLOGY.md`, `docs/KAN71_HOLDOUT_SCORE.md`,
   `docs/CICIOT_BENIGN_GENERALIZATION.md`, `docs/KAN23_CICIOT_TRANSFER.md`,
   `docs/KAN66_PI_BENIGN.md`).

---

## Sunum akışı (11 slayt, ~12 dk)

### 1. Başlık
IoT Botnet Tespitinde Makine Öğrenmesi Modellerinin Veri Setleri Arası Genellenebilirliği
- Şükrü Biçer
- Uygulama: OmniGuard eAI — yerel IoT botnet tespiti ve geri alınabilir karantina

### 2. Problem
- IoT cihazları botnetlerin (Mirai, Okiru, Torii) birincil hedefi
- Literatürde %99'a yakın doğruluk raporları yaygın
- Bu skorlar genelde aynı veri setinin içinden, rastgele bölünmüş verilerle ölçülüyor
- Soru: Bir veri setinde eğitilen model başka cihazlarda, başka ağlarda çalışır mı?

Not: Gerçek dünyada model hiç görmediği cihazlarla karşılaşır. Bu sunumda tek bir sayıyı değil, modelin veri kaynağı değiştiğinde ne olduğunu ölçüyorum.

### 3. Sistem: OmniGuard eAI
- Trafik → 5 sn pencerede 14 özellik → Random Forest → karar politikası → karantina
- Tamamen yerel, buluta veri gitmiyor
- N=2: iki ardışık anormal pencere olmadan karantina yok
- nftables ile 300 sn süreli, kendiliğinden kalkan karantina

### 4. Özellikler (paket içeriğine bakmadan)
- Paket sayısı, bayt toplamı/ortalaması/sapması
- Benzersiz hedef IP ve port sayısı, en sık hedefin payı
- TCP / UDP / ICMP oranları
- Sadece-SYN ve RST oranları (tarama davranışı)

Not: İçerik değil davranış: şifreli trafikte de çalışır, düşük donanımda hızlıdır.

### 5. Deney tasarımı
- Eğitim: IoT-23 (Stratosphere Lab)
- Bölme: rastgele satır değil, cihaz/yakalama bazında ayrık
- Dış kaynak: CICIoT2023 — 116 GB ham PCAP, 59 cihaz, 322.393 benign pencere
- Tek seferlik test: sonuç görüldükten sonra hiçbir ayar değiştirilmedi
- Fiziksel test: Raspberry Pi 5 üzerinde gerçek, yeni benign trafik

### 6. Sonuç 1 — Aynı veri setinde bile düşüş
- Doğrulama: kötücül pencerelerin %94.5'i yakalandı
- Test bölümü (seed 1): %41.2
- Görülmemiş 3 IoT-23 yakalaması: Mirai %0, Okiru %0, Torii %1.53
- Mirai eğitimde olmasına rağmen yeni Mirai yakalaması hiç tespit edilmedi

Not: Model saldırı ailesini değil, eğitimdeki cihazın ve ağın özelliklerini öğrenmiş. Bu, cihaz/ortam karışıklığının (confound) en güçlü kanıtı.

### 7. Sonuç 2 — Başka veri setinde yanlış alarm
- CICIoT2023 benign trafik, IoT-23 modeli (KAN-19)
- Geliştirme (48 cihaz): %19.55 yanlış pozitif, 1.710 yanlış karantina
- Tek seferlik holdout (11 cihaz): %21.97 yanlış pozitif, 532 yanlış karantina
- Raspberry Pi 5 benign: 328 pencerenin %75'i alarm, 10 yanlış karantina, 2.980 sn engel

### 8. Sonuç 3 — Daha genel model, yeni ödünleşim
- Düzenlileştirilmiş ExtraTrees adayı
- CICIoT benign yanlış pozitif: %19.55 → %0.957
- Raspberry Pi: 328 pencerede 0 alarm, 0 karantina
- Ama CICIoT Backdoor stres testi yakalama: %25.56 → %6.41

Not: Yanlış alarmı düşüren model saldırıyı da daha az yakaladı. Genellenebilirlik tek bir metrikle çözülmüyor.

### 9. Canlı demo
- `python ders\demo.py`
- Normal trafik → tarama → SUSPICIOUS → QUARANTINED → süre dolunca serbest
- Ardından ölçülmüş genellenebilirlik sonuçları ekranda

Not: Demoda gerçek özellik çıkarıcı ve politika kodu çalışıyor; skor ve güvenlik duvarı bu dizüstünde simüle.

### 10. Çıkarımlar
- Tek veri setindeki yüksek doğruluk, genellenebilirlik kanıtı değildir
- Rastgele satır bölme sonuçları şişirir; cihaz bazlı bölme şart
- Hacim ağırlıklı özellikler cihaza/ağa bağlı; eşik başka ortama taşınmıyor
- Güvenli tasarım (N=2, süreli karantina) model hatalarının zararını sınırlar

### 11. Gelecek çalışma ve sorular
- Birden çok kaynaktan benign veriyle eğitim
- Ölçekten bağımsız (oran tabanlı) özellikler
- Yeni, hiç okunmamış bir holdout ile tekrar değerlendirme
- Sorular?

---

## Muhtemel sorular
- **Neden %99 demiyorsun?** O sayı modelin seçildiği doğrulama verisinde ölçüldü; görülmemiş cihaz garantisi değil.
- **Neden N=2?** Tek pencerelik benign sıçramalar yanlış karantinaya yol açıyordu; N=2 bunları kaldırdı.
- **Pi performansı?** Pi'de yalnızca fonksiyonel test yapıldı; süre ölçümleri x86 Docker'da (çıkarım ~40 ms, bellek ~128 MB).
