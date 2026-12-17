# Literatür taraması — IoT botnet tespiti ve veri setleri arası genellenebilirlik

Kaynakların hepsi web üzerinden bulunup doğrulandı (17.12.2026). Metrikler yalnızca makalenin kendisinden,
özetinden veya resmi sayfasından alındı. Erişilemeyen metrikler "erişilemedi" olarak işaretlendi.
**Rapora koymadan önce:** [10]'un geri çekilme durumunu kontrol et. [17]–[21] 2026 tarihli; [19] ve [21]
hakem sürecinden geçmemiş arXiv ön baskılarıdır.

## A. Veri seti ve tehdit çalışmaları
1. Garcia S., Parmisano A., Erquiaga M.J. (2020). *IoT-23: A labeled dataset with malicious and benign IoT network traffic.* Stratosphere Lab, CTU. DOI: 10.5281/zenodo.4743746 — Ana veri seti; 20 kötücül + 3 benign yakalama.
2. Neto E.C.P. ve ark. (2023). *CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment.* Sensors 23(13):5941. DOI: 10.3390/s23135941 — 105 cihaz, 33 saldırı; ikili sınıflamada tüm yöntemlerde accuracy >%98.
3. Meidan Y. ve ark. (2018). *N-BaIoT—Network-Based Detection of IoT Botnet Attacks Using Deep Autoencoders.* IEEE Pervasive Computing 17(3). DOI: 10.1109/MPRV.2018.03367731 — Cihaz başına autoencoder; TPR %100, FPR 0.007. Cihaza özel model gerektirir.
4. Koroniotis N. ve ark. (2019). *Towards the development of realistic botnet dataset in the IoT for network forensic analytics: Bot-IoT dataset.* Future Generation Computer Systems 100:779–796. DOI: 10.1016/j.future.2019.05.041 — SVM accuracy 0.9999 iken FPR 0.866: dengesiz veride accuracy yanıltıcı.
5. Alsaedi A. ve ark. (2020). *TON_IoT Telemetry Dataset.* IEEE Access 8:165130–165150. DOI: 10.1109/ACCESS.2020.3022862 — Veri setleri arası çalışmalarda sık kullanılan hedef set.
6. Mirsky Y. ve ark. (2018). *Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection.* NDSS 2018. arXiv:1802.09089 — Etiketsiz, çevrimiçi, Raspberry Pi'de çalışan yaklaşım.
7. Antonakakis M. ve ark. (2017). *Understanding the Mirai Botnet.* USENIX Security 2017, 1093–1110 — Mirai ~600 bin enfeksiyona ulaştı.
8. Ferrag M.A. ve ark. (2022). *Edge-IIoTset.* IEEE Access 10:40281–40306. DOI: 10.1109/ACCESS.2022.3165809 — 14 saldırı, 61 özellik; metrik erişilemedi.

## B. Tek veri setinde tespit
9. Krzysztoń E. ve ark. (2024). *A Comparative Analysis of Anomaly Detection Methods in IoT Networks.* Applied Sciences 14(24):11545. DOI: 10.3390/app142411545 — IoT-23/CICIoT2023'te RF için %99.16–100 accuracy.
10. Alissa K. ve ark. (2022). *Botnet Attack Detection in IoT Using Machine Learning.* Computational Intelligence and Neuroscience. DOI: 10.1155/2022/4515642 — IoT-23, en iyi DT %94 accuracy. **Geri çekilme durumu doğrulanmadı.**
11. Hasan T. ve ark. (2023). *Securing Industrial IoT Against Botnet Attacks Using Hybrid Deep Learning.* IEEE TNSE 10(5):2952–2963. DOI: 10.1109/TNSE.2022.3168533 — N-BaIoT, LSTM-DNN, %99.90 (ön baskıdan).

## C. Veri setleri arası genellenebilirlik ve veri kalitesi
12. Sarhan M. ve ark. (2020). *NetFlow Datasets for ML-based NIDS.* arXiv:2011.09144 — Aynı BoT-IoT trafiği farklı özelliklerle: accuracy %100 → %93.82.
13. Sarhan M. ve ark. (2022). *Towards a Standard Feature Set for NIDS Datasets.* Mobile Networks and Applications. DOI: 10.1007/s11036-021-01843-0 — Ortak NetFlow özellik seti önerisi.
14. Layeghy S., Portmann M. (2023). *Explainable Cross-domain Evaluation of ML-based NIDS.* Computers & Electrical Engineering 108:108692. DOI: 10.1016/j.compeleceng.2023.108692 — Veri seti içinde F1 %99.82, BoT-IoT→UNSW-NB15 F1 %4.90; denetimli modellerde ortalama düşüş %56.28.
15. Apruzzese G., Pajola L., Conti M. (2022). *The Cross-evaluation of ML-based NIDS.* IEEE TNSM. DOI: 10.1109/TNSM.2022.3157344 — Çapraz değerlendirme çerçevesi (XeNIDS).
16. Kostas K., Just M., Lones M. (2025). *IoTGeM: Generalizable Models for Behaviour-Based IoT Attack Detection.* Computer Networks 270:111550. DOI: 10.1016/j.comnet.2025.111550 — Pencere tabanlı özellikler akış tabanlılardan daha iyi genelleniyor; sızıntı eleştirisi.
17. Alghamdi A., Dardouri S. (2026). *Benchmarking and Cross-Dataset Evaluation of AI-Based IDS for Smart City IoT Networks.* Computers 15(6):340. DOI: 10.3390/computers15060340 — Veri seti içinde 0.996–0.999, veri setleri arasında belirgin düşüş.
18. Eren K.K. ve ark. (2026). *Distributional drift in IoT IDS: implications for cross-dataset generalization.* Electronics 15(11):2307. DOI: 10.3390/electronics15112307 — Düşüşün nedeni dağılım kayması.
19. Bhilwarawala A. ve ark. (2026). *BRIDGE and TCH-Net: Cross-Domain IoT Botnet Detection.* arXiv:2604.11324 — Leave-one-dataset-out F1 0.39–0.47.
20. Guerra-Manzanares A., Huang J. (2026). *Exploring Robust Intrusion Detection: Feature Transferability in IoT Botnet Attack Detection.* ICISSP 2026, 620–631. arXiv:2602.23874 — Alanlar arası accuracy ~0.5, precision çok düşük.
21. Noura H.N., Salman O. (2026). *IoT-PRISM: CICIoT2023, CICIoMT2024 and CIC IIoT 2025 Rebuilt from Their Packet Captures.* arXiv:2612.10484 — Etiket düzeltmesiyle benign FPR %8.11 → %0.36.
22. Engelen G., Rimmer V., Joosen W. (2021). *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study.* IEEE SPW 2021, 7–12. DOI: 10.1109/SPW53761.2021.00009 — İzlerin %20'den fazlası düzeltildi.
23. Lanvin M. ve ark. (2023). *Errors in the CICIDS2017 Dataset and the Significant Differences in Detection Performances It Makes.* CRiSIS 2022, LNCS 13857:18–33. DOI: 10.1007/978-3-031-31108-6_2.

## D. Metodoloji
24. Arp D. ve ark. (2022). *Dos and Don'ts of Machine Learning in Computer Security.* USENIX Security 2022, 3971–3988 — Örnekleme yanlılığı, veri gözetleme, uygunsuz metrik tuzakları.
25. Sommer R., Paxson V. (2010). *Outside the Closed World: On Using Machine Learning for Network Intrusion Detection.* IEEE S&P 2010, 305–316. DOI: 10.1109/SP.2010.25 — Saldırı tespitinde yanlış pozitifin maliyeti.
26. Pendlebury F. ve ark. (2019). *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time.* USENIX Security 2019, 729–746 — Uzamsal/zamansal yanlılık sonuçları şişirir.

## Sentez (rapor için)
1. Tek veri setinde %99+ yaygın [2][3][9][11][17].
2. Veri setleri arası testte belirgin düşüş tutarlı bir bulgu: F1 %99.82 → %4.90 [14], LODO F1 0.39–0.47 [19], accuracy ~0.5 [20].
3. Nedenleri: veri setine özgü korelasyonlar [14], dağılım kayması [18], farklı özellik çıkarıcılar [12][20].
4. Alanlar arası testte yanlış pozitif öne çıkıyor [20][21][25].
5. Dengesiz veride accuracy yanıltıcı [4][24]; rastgele bölme ve sızıntı sonuçları şişiriyor [16][24][26].
6. Benchmark veri setlerinin etiketleri hatalı olabiliyor [22][23].

**Bu çalışmayla karşılaştırma:** IoT-23 doğrulamasında F1 0.97 (literatürdeki tek veri seti sonuçlarıyla uyumlu);
görülmemiş yakalamalarda yakalama %0–1.53, CICIoT2023 benign trafikte FPR %19.55–21.97 — [14][19][20] ile aynı yönde.
