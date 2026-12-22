# DivineGuard

> **English summary** · [Türkçe ayrıntılar aşağıda](#ne-yapar)

DivineGuard is a free, open-source antivirus for Windows 10/11 (x64), written in C# / .NET 10 and licensed under GPL-2.0-only.

**Features**
- **Real-time protection:** New and modified files are scanned as soon as they are written to disk.
- **Process protection:** Every program that starts is scanned and stopped if malicious.
- **Deep scanning:** A libclamav-based engine runs inside the DivineGuard service and looks inside archives, documents and packed executables.
- **YARA rules:** The same engine also runs YARA rules. It ships with the [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules) rule set (MIT), and you can add your own rules.
- **Quarantine:** Detected threats are quarantined and can be restored.
- **On-demand scans:** Quick, full and custom scans.
- **Interfaces:** Desktop app, system tray, and command line (`divineguard`).
- **Tamper resistance:** Protection settings can only be changed with administrator approval (UAC), so malware running as the user cannot switch protection off.

**Download & install**
1. Download `DivineGuard-<version>-win-x64.zip` from [Releases](https://github.com/ozgunokan/DivineGuard-Antivirus/releases) and extract it.
2. Run `scripts\install-service.ps1` in an administrator PowerShell.

The installer lists every system change and asks for confirmation before making any.

- **Requires:** [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).
- **Uninstall:** `scripts\uninstall-service.ps1`

**Privacy:** There is no telemetry, and scanned files are never uploaded. The program only connects to the internet to download virus definitions: from the DivineGuard signature mirror (a copy of abuse.ch MalwareBazaar and ClamAV, signed by the project), and directly from abuse.ch and the official ClamAV mirrors if the mirror is unavailable. See the [Privacy policy](#privacy-policy).

**Code signing:** See the [Code signing policy](#code-signing-policy).

---


Windows için açık kaynak antivirüs. C# / .NET 10. Lisans: GPL-2.0-only.

<a id="ne-yapar"></a>**Ne yapar:**
- **Gerçek zamanlı koruma:** Yeni ve değişen dosyaları, diske yazılır yazılmaz tarar.
- **Süreç koruması:** Başlayan her programı tarar, zararlıysa durdurur.
- **Derin tarama:** Arşivlerin, belgelerin ve paketlenmiş programların içine bakar.
- **YARA kuralları:** Zararlı ailelerini, dosyanın hash'i değişse bile yakalar. Hazır kurallarla gelir; kendi kurallarını da ekleyebilirsin.
- **Karantina:** Tehditleri etkisiz hale getirir; istenirse geri yüklenebilir.
- **Elle tarama:** Hızlı, tam ve özel tarama.
- Arayüzden, sistem tepsisinden ve komut satırından kullanılır.
- **Virüs veritabanı kaynakları:** abuse.ch MalwareBazaar ve Cisco Talos (ClamAV), DivineGuard'ın imza aynasından; anahtar gerekmez.

**İndirme ve kurulum:**
1. [Releases](../../releases) sayfasından `DivineGuard-<sürüm>-win-x64.zip` dosyasını indirip açın.
2. Yönetici PowerShell'de `scripts\install-service.ps1` çalıştırın.

Kurulum hangi değişiklikleri yapacağını listeler ve onay ister.

- **Gereksinim:** Windows 10/11 x64 ve [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).
- **Kaldırma:** `scripts\uninstall-service.ps1`

## Durum

- **1. adım tamam:** tarama motoru, imza güncelleyici, komut satırı aracı.
- **2. adım tamam:** gerçek zamanlı koruma, süreç koruması, karantina, izin listesi, Windows Servisi.
- **3. adım tamam:** arayüz (WPF), sistem tepsisi ve bildirimler, servis-arayüz iletişimi, kurulum betiği.
- **4. adım (yazıldı, gerçek motorla denendi):** Derin tarama motoru, servisin içinde.

| Parça | Dosya |
|---|---|
| Tarayıcı (dosyayı bir kez okur, SHA-256 + ilk 64 KB) | `src/DivineGuard.Core/Scanner.cs` |
| EICAR test dosyası motoru | `src/DivineGuard.Core/Engines/EicarEngine.cs` |
| Hash motoru (MalwareBazaar + özel liste) | `src/DivineGuard.Core/Engines/HashEngine.cs` |
| İmza veritabanı (sıralı ikili dosya, aile adlarıyla) | `src/DivineGuard.Core/Signatures/HashDatabase.cs` |
| İzin listesi (güvenli dosyalar) | `src/DivineGuard.Core/Signatures/AllowList.cs` |
| MalwareBazaar güncelleyici (kaldığı yerden devam, istek sınırına uyar) | `src/DivineGuard.Core/Updates/SignatureUpdater.cs` |
| Gerçek zamanlı dosya izleyici | `src/DivineGuard.Core/Protection/RealTimeMonitor.cs` |
| Süreç koruması (zararlı programı durdurur) | `src/DivineGuard.Core/Protection/ProcessGuard.cs` |
| Tehdit işleyici + tespit geçmişi | `src/DivineGuard.Core/Protection/ThreatHandler.cs` |
| Karantina | `src/DivineGuard.Core/Quarantine/QuarantineStore.cs` |
| Servis-arayüz iletişimi (adlandırılmış kanal) | `src/DivineGuard.Core/Ipc/`, `src/DivineGuard.Service/PipeServer.cs` |
| Windows Servisi | `src/DivineGuard.Service/ProtectionService.cs`, `ProtectionEngine.cs` |
| Derin tarama motoru (libclamav, süreç içinde) | `src/DivineGuard.Core/DeepScan/DeepScanEngine.cs`, `src/DivineGuard.Core/Engines/DeepEngine.cs` |
| Derin tarama yöneticisi (imza indirme, yükleme, güncelleme) | `src/DivineGuard.Core/DeepScan/DeepScanService.cs` |
| Servis içi taramalar (arayüz ve komut satırı için) | `src/DivineGuard.Service/ScanJobManager.cs` |
| Arayüz | `src/DivineGuard.App/` |
| Komut satırı | `src/DivineGuard.Cli/Program.cs` |
| App Control (bilinmeyen programları çalışmadan önce engelleme) | `src/DivineGuard.Core/AppControl/`, `scripts/appcontrol.ps1` |
| Defender'ı DivineGuard çalışırken kapatma | `src/DivineGuard.Core/Defender/DefenderControl.cs`, `scripts/defender.ps1` |

## Kurulum

**Kolay yol:** `DivineGuard-Kurulum-<sürüm>.exe` dosyasını çalıştırın (yönetici izni ister). Kurulum programı:
- Kurcalama Korumasını denetler. Açıksa devam etmez; nasıl kapatılacağını anlatır ve "Kontrol et" ile tekrar bakar.
- .NET 10 Masaüstü Çalışma Zamanı yoksa Microsoft'tan indirir, Microsoft imzasını doğrulayıp kurar.
- DivineGuard'ı kurar, tarama motorunu indirir, App Control'ü denetim modunda açar (zaten açıksa dokunmaz) ve Defender'ı kapatır.
- Günlüğü `%TEMP%\DivineGuard-Kurulum.log` dosyasına yazar.
- Başarılı kurulumdan sonra bilgisayarı yeniden başlatır (Windows Güvenliği bildirimlerinin susması için gerekli). Arayüz kurulumdan hemen sonra açılmaz, yeniden başlatınca tepsiden başlar. "Yeniden başlat" düğmesi önce onay ister; pencere kapatılırsa Windows 10 dakika sonra uyarıyla yeniden başlatır (`shutdown /a` iptal eder).

Kurulum dosyası imzasız olduğu için Windows "Bilinmeyen yayımcı" uyarısı gösterir: "Ek bilgi" → "Yine de çalıştır". Kurulum programını üretmek: `scripts\build-package.ps1 -Version <sürüm>` (çıktı: `artifacts\setup`).

**Betikle:** yönetici PowerShell'de

```powershell
C:\antiv\scripts\install-service.ps1
```

Kurulum:
- Servisi, arayüzü ve komut satırı aracını `C:\Program Files\DivineGuard` klasörüne kurar.
- Koruma servisini otomatik başlayacak şekilde kaydeder; çökerse kendini yeniden başlatır.
- Arayüzü Windows açılışında sistem tepsisinde başlatır; Başlat menüsüne ve masaüstüne kısayol ekler.
- `C:\ProgramData\DivineGuard` klasöründe yazma iznini yalnızca SYSTEM'e ve Yöneticilere verir. Böylece kullanıcı hesabında çalışan bir zararlı ayarları değiştirip korumayı kapatamaz. Karantina klasörünü kullanıcılar okuyamaz bile.

Kaldırmak için Ayarlar → Uygulamalar → DivineGuard Antivirüs → Kaldır, ya da `C:\Program Files\DivineGuard\scripts\uninstall-service.ps1` (verileri de silmek için `-RemoveData`).

## Arayüz

- **Genel Bakış:** koruma durumu (altın kalkan = korunuyor, turuncu = dikkat, kırmızı = servis yok), dört bilgi kutusu, son tespitler, hızlı tarama ve güncelleme düğmeleri.
- **Tarama:** hızlı (İndirilenler, Masaüstü, Belgeler, geçici klasörler, açılış programları, çalışan programlar), tam (tüm sabit diskler) ve özel (seçilen klasör) tarama. Bulunan tehditler servise karantinaya aldırılır.
- **Karantina:** geri yükleme (yönetici izni ister, dosyayı izin listesine ekler) ve kalıcı silme.
- **Geçmiş:** tüm tespitler ve ne yapıldığı.
- **Ayarlar:** gerçek zamanlı koruma, süreç koruması, tehdit eylemi, izlenen klasörler, Auth-Key, güncelleme aralığı. Değişiklikler servisi yeniden başlatmadan hemen uygulanır.
- **Ayarlar** ayrıca USB taramasını, otomatik güncellemeyi ve tarama dışında bırakılanları içerir.
- **Sistem tepsisi:** pencere kapatılınca tepside kalır; tehdit engellenince ve servis durunca Windows bildirimi gösterir. Simge durumu gösterir: mavi kalkan = korunuyor, turuncu nokta = dikkat (duraklatıldı, koruma kapalı, veritabanı boş), kırmızı nokta = servis çalışmıyor. Bir tarama (hızlı/tam/özel ya da USB) sürerken köşede dönen bir halka görünür (korunuyorken yeşil, dikkat durumunda turuncu). DivineGuard'ın yeni sürümü indirilip kurulurken ya da elle "Virüs veritabanını güncelle" denince köşede mor rozette ucu oklu dönen bir yay görünür; kurulum başlamadan önce "DivineGuard güncelleniyor" bildirimi gelir, simge birkaç saniye kaybolup yeni sürümle geri gelir. Saatlik otomatik veritabanı güncellemelerinde simge değişmez. Sağ tık menüsü: aç, hızlı tarama, veritabanını güncelle, korumayı duraklat/sürdür.

Güvenlik kuralı: durum, geçmiş, tarama ve güncelleme herkese açık. Korumayı zayıflatan işlemler (ayar değiştirmek, karantinadan geri yüklemek) UAC onaylı yönetici ister. Arayüz bu durumda "Yönetici olarak aç" düğmesi gösterir. Servis, arayüzden gelen "şu dosyayı karantinaya al" isteğinde dosyayı kendisi yeniden tarar; temiz çıkan dosyayı karantinaya almaz.

## Koruma servisi

- `C:\Users`, `C:\ProgramData` ve `C:\Windows\Temp` klasörlerindeki yeni ve değişen dosyaları tarar (Ayarlar'dan değiştirilebilir).
- Yazılmakta olan dosyayı (örneğin süren bir indirmeyi) yazım bitince tarar.
- Başlayan her programın dosyasını tarar. Zararlıysa programı alt süreçleriyle birlikte durdurur ve dosyayı karantinaya alır. Sistem yetkisiyle çalışınca WMI ile anında yakalar, değilse süreç listesini 0,75 saniyede bir kontrol eder.
- İmzaları saatte bir günceller ve yeniden başlamadan yeni imzalara geçer.
- Tespitleri `logs\detections.jsonl`, durumunu `logs\status.json` dosyasına yazar.

Sınırı: kullanıcı modunda çalıştığı için dosya diske yazıldıktan ve program başladıktan **hemen sonra** müdahale eder; öncesinde araya giremez (bunun için imzalı çekirdek sürücüsü gerekir).

## Derin tarama

DivineGuard tek bir uygulamadır: derin tarama motoru ayrı bir program olarak çalışmaz, koruma servisinin (`DivineGuardService.exe`) içine yüklenen bir kütüphanedir. Ağ portu açılmaz.

- Motor, açık kaynak ClamAV® kütüphanesine (libclamav, GPLv2) dayanır. Kurulum betiği resmi Windows paketini (`clamav-1.5.5.win.x64.zip`, ~215 MB) clamav.net'ten indirir. Paketin SHA-256 özetini, GPG ile doğrulanmış sabit değerle karşılaştırır (yeni sürümlerde `scripts/clamav-talos-signing-key.asc` ile GPG imzasını doğrular). Yalnızca kütüphaneleri, imza güncelleyicisini (`dgupdate.exe`), sertifikaları ve lisans metinlerini `C:\Program Files\DivineGuard\engine` klasörüne kopyalar (~71 MB). Doğrulanamazsa motor kurulmaz, DivineGuard onsuz kurulur. İnternetsiz kurulum: `-EnginePackage <yol>`, motorsuz: `-SkipEngine`.
- İlk açılışta imzalar indirilir (~110 MB; mod değiştirince yeniden inmesin diye ikisi için de), sonra 4 saatte bir güncellenir. Yeni imzalar gelince motor yeniden yüklenir (birkaç saniye; bellek iki katına çıkmasın diye önce eskisi bırakılır).
- Bellek: **Hafif** (varsayılan, güncel tehditler, ~340 bin imza) yaklaşık 650 MB; **Tam** (eski zararlılar dahil, ~3,6 milyon imza) yaklaşık 1 GB. Ayarlar'dan mod seçilir veya motor kapatılır.
- Arayüz ve komut satırı taramaları servise yaptırılır (`scan.start` / `scan.status` / `scan.cancel`). Servis dosyaları **isteyen kullanıcının kimliğiyle** açar: kullanıcı servise okuma izni olmayan bir dosyayı okutamaz. Her kullanıcı yalnızca kendi taramalarını görür. Göreli ve ağ yolları reddedilir.
- Dosyalar belleğe eşlenerek (memory-mapped) taranır, RAM'e kopyalanmaz. Arşivlerin açıldığı geçici klasör (`engine\tmp`) yalnızca SYSTEM ve Yöneticilere açıktır.
- Motor hazır değilse (imzalar iniyor, yükleniyor) diğer motorlar çalışmaya devam eder ve tarama sonucu bunu söyler. Hazır olunca çalışan programlar yeniden taranır.
- Veriler: `C:\ProgramData\DivineGuard\engine\` (`db\`, `tmp\`, `update.conf`, `update.log`). Eski sürümün `clamav` klasörleri kurulumda kaldırılır; indirilmiş imzalar yeni yere taşınır.
- Geliştirme: `DIVINEGUARD_ENGINE` (motor klasörü), `DIVINEGUARD_DATA` (veri klasörü), `DIVINEGUARD_PIPE` (kanal adı; kurulu servisle çakışmasın diye). Gerçek motor testi: `DIVINEGUARD_TEST_ENGINE` ve `DIVINEGUARD_TEST_ENGINE_DB` verilirse çalışır.
- **Sezgisel tespitler:** ClamAV'ın kaba "genel" imzaları (`Win.Packed.*`, `*Generic*`, `Heuristics.*`) Chromium/Electron tabanlı meşru programlarda (Discord, Steam, NVIDIA app…) sık yanlış alarm verir; ticari antivirüsler bunu bulut itibar veritabanıyla çözer, ClamAV'da bu yoktur. Bu yüzden DivineGuard bu tespitleri kesin saymaz:
  - Dosya **geçerli imzalıysa** (Windows imzayı ve sertifika iptalini doğrular) temiz sayılır; sonuçta yayıncı ve yok sayılan tespit yazılır.
  - İmzasızsa **şüpheli** sayılır: karantinaya alınmaz, program durdurulmaz; geçmişe yazılır ve bildirim gösterilir. App Control'e onaylanmaz, yani engelleme modunda sen izin verene kadar çalışamaz. Güveniyorsan `divineguard allow <dosya>` (yönetici), tanımıyorsan tarama ekranından karantinaya al.
  - Kesin imza eşleşmeleri (MalwareBazaar, ClamAV'ın aile imzaları) ve YARA tespitleri her zaman tehdittir, imzalı dosyada da.
- Lisans: DivineGuard paylaşılırsa GPLv2 gereği "Hakkında"daki atıf satırı ve `engine\COPYING.txt` / `engine\licenses\` kalmalıdır.

## YARA kuralları

YARA kurallarını ayrı bir motor değil, derin tarama motoru (libclamav) çalıştırır. Bu yüzden ek bir program ya da bellek yükü getirmez: hazır kurallar yaklaşık 50 MB ekler.

- **Hazır kurallar:** [ReversingLabs YARA kuralları](https://github.com/reversinglabs/reversinglabs-yara-rules) (MIT lisansı), `rules/reversinglabs/` klasöründe. Fidye yazılımı, arka kapı, şifre çalan ve virüs ailelerini kapsar. Kurulumda `C:\Program Files\DivineGuard\engine\rules` klasörüne kopyalanır.
- **Kendi kuralların:** `.yar` veya `.yara` dosyalarını `C:\ProgramData\DivineGuard\rules` klasörüne koy. Servis en geç 5 dakika içinde yükler. Bu klasöre yalnızca yöneticiler yazabilir; böylece bir zararlı kural ekleyip istediği dosyayı karantinaya aldıramaz.
- **Desteklenmeyen kurallar:** libclamav YARA'nın modüllerini (`import "pe"`, `math` gibi) desteklemez. Bu tür ya da hatalı kural dosyaları tek tek denenip atlanır; motor düşmez, nedeni olay günlüğüne yazılır.
- **Tespit adı:** YARA tespitleri `YARA.<kural adı>` olarak görünür. Böylece bir yanlış alarmın hangi kuraldan geldiği hemen anlaşılır.
- **Dikkat:** Çok genel yazılmış bir kural zararsız dosyaları da yakalar ve karantinaya aldırabilir. Yeni bir kuralı önce bir klasörde `divineguard scan` ile dene.

## Programları çalışmadan önce engelleme (App Control)

Bir programın çalışmadan önce durdurulması normalde imzalı bir çekirdek sürücüsü ister (ücretli sertifika ve Microsoft onayı). DivineGuard bunun yerine Windows'un içinde gelen **App Control** özelliğini kullanır: ücretsizdir, sürücü ya da sertifika gerektirmez. Windows 10 1903 veya üstü gerekir. Windows 11 22H2 ve sonrasında politikalar yeniden başlatmadan yüklenip kaldırılır; Windows 10'da da yeniden başlatmadan yüklenir, ama kaldırma yeniden başlatınca tamamlanır.

- **Nasıl çalışır:** Kararı Windows çekirdeği verir. Microsoft imzalı her şey ve DivineGuard'ın kendi klasörü serbesttir. Diğer her program ancak DivineGuard onu tarayıp temiz bulduktan sonra çalışabilir. Servis çökse bile onaylanmamış program çalışamaz.
- **Onay:** İzlenen klasörlere yazılan programlar yazılır yazılmaz (genelde 1 sn içinde), diğerleri ilk çalıştırılmak istendiğinde taranıp onaylanır. Engelleme modunda ilk çalıştırma birkaç saniye engellenebilir; tekrar açmak yeterlidir. Onaylar, derin tarama hazırken yapılır; tarama ile onay arasında dosya değiştirilirse onaylanmaz.
- **Önce denetim modu:** `scripts\appcontrol.ps1 -Mode Audit` hiçbir şeyi engellemez, Windows yalnızca "engellerdim" diye kaydeder ve DivineGuard bu programları onaylar. Birkaç gün sonra `-Mode Enforce` ile engellemeye geçilir; betik geçmeden önce hâlâ onaysız görünen programları listeler. `-Mode Remove` kaldırır.
- **Betikler:** PowerShell ve VBScript denetimi kapalıdır (açılırsa yönetim betikleri bozulur); betikleri gerçek zamanlı koruma tarar.
- **Durum:** `divineguard appcontrol status`. Kurulu programları baştan onaylamak için: `divineguard appcontrol inventory`.
- **Kaldırma:** `uninstall-service.ps1` App Control politikalarını da kaldırır; DivineGuard olmadan engelleme kalmaz.

### Microsoft Defender

İki antivirüs aynı dosyayı taramasın diye `scripts\defender.ps1 -Disable`, DivineGuard çalışırken Defender'ın gerçek zamanlı korumasını kapatır; servis durunca geri açılır. Bir bekçi görev, DivineGuard çalışmıyorsa Defender'ı 5 dakika içinde ve her açılışta geri açar. Geri almak: `-Enable`.

- Windows, **Kurcalama Koruması** açıkken hiçbir programın Defender'ı kapatmasına izin vermez. Her cihazda bir kez elle kapatılmalıdır: Windows Güvenliği → Virüs ve tehdit koruması → Ayarları yönet.
- Windows Güvenliği "virüs koruması kapalı" uyarısı verir, çünkü DivineGuard'ın Windows'a antivirüs olarak kaydolması Microsoft'un ücretli MVI programını gerektirir. Bu yüzden `-Disable`, Windows Güvenliği'nin ve Defender'ın bildirimlerini ilkeyle kapatır (`DisableNotifications`, `Notification_Suppress`); tam etkisi için oturumu kapatıp açın. Windows Güvenliği'nin diğer bildirimleri (ör. güvenlik duvarı) de gösterilmez. `-Enable` ve kaldırma bunları geri açar.

### Korumayı duraklatma

Saatin yanındaki DivineGuard simgesine sağ tıklayıp **Korumayı duraklat** → 15 dakika, 1 saat ya da bilgisayar yeniden başlatılana kadar. Yönetici onayı ister. Duraklatınca gerçek zamanlı koruma ve süreç koruması durur; App Control çalışmaya devam eder (engelleme modunda onaysız programlar yine çalışmaz, ama engellenen program taranıp onaylanabilir). Süre dolunca, servis ya da bilgisayar yeniden başlayınca koruma kendiliğinden açılır; hemen açmak için **Korumayı sürdür**. Komut satırı: `divineguard pause <dakika|0>`, `divineguard resume`.

### Tarama dışında bırakma

Ayarlar → **Tarama dışında bırakılanlar**: klasör ya da dosya ekleyin. Bu yollar hiçbir taramada okunmaz, temiz sayılır ve içlerindeki programlar App Control'de onaylanır. Yalnızca yönetici değiştirebilir; bütün bir sürücü (`C:\`) eklenemez. Komut satırı (birden çok bilgisayara betikle dağıtmak için): `divineguard exclude list`, `divineguard exclude add <yol...>`, `divineguard exclude remove <yol...>`.

### USB taraması

USB bellek ya da USB ile bağlı harici disk takılınca bütün sürücü arka planda taranır. Tehditler gerçek zamanlı korumadaki gibi karantinaya alınır, şüpheliler bildirilir. Tepsi simgesi taramanın başladığını ve sonucunu bildirir; sürücü erken çıkarılırsa tarama sessizce biter. Ayarlar → **USB taraması** ile kapatılabilir. Koruma duraklatılmışken takılan sürücüler taranmaz.

### Otomatik güncelleme

Servis 6 saatte bir GitHub'daki son sürüme bakar. Yeni sürüm varsa kurulum dosyasını `%ProgramData%\DivineGuard\updates` klasörüne indirir ve yalnızca şu koşullar sağlanırsa pencere açmadan kurar:

- dosyanın imzası (`.sig`, ECDSA P-256) DivineGuard'ın içine gömülü açık anahtarla doğrulanır;
- dosyanın sürümü etiketle aynıdır ve kurulu sürümden yenidir;
- indirme adresi bu deponun GitHub sürümleridir.

Kurulum sırasında servis birkaç saniye yeniden başlar, arayüz açık oturumlarda kendiliğinden yeniden açılır ve "güncellendi" bildirimi gösterir. Yeniden başlatma gerekmez. Günlük: `%ProgramData%\DivineGuard\logs\guncelleme.log`. Hemen denetlemek için `divineguard upgrade`; kapatmak için Ayarlar → **Otomatik güncelleme**.

Sürüm imzası GitHub Actions'ta `UPDATE_SIGNING_KEY` sırrıyla atılır. Sır tanımlı değilse sürüm yine yayınlanır ama `.sig` olmadığı için kurulu bilgisayarlar o sürüme kendiliğinden geçmez.

## İmzalar

- **İmza aynası** (0.2.8+): `https://divineguard-sign.go.altare.global`. GitHub Actions ([`.github/workflows/signatures.yml`](.github/workflows/signatures.yml)) saatte bir abuse.ch MalwareBazaar listelerini, 4 saatte bir ClamAV veritabanını çekip buraya koyar. DivineGuard önce aynayı dener; abuse.ch anahtarı gerekmez, abuse.ch'nin istek sınırına takılmaz.
  - MalwareBazaar listeleri aynanın imzalı listesiyle (`index.json` + `.sig`, ECDSA P-256, DivineGuard'a gömülü açık anahtar) doğrulanır: dosyanın SHA-256'sı ve boyutu tutmalı, liste 6 saatten (tam liste 3 günden) eski olmamalı. ClamAV dosyaları Cisco Talos'un kendi imzasıyla doğrulanır; aynadaki günlük veritabanı 36 saatten eskiyse doğrudan ClamAV'dan indirilir.
  - Ayna ulaşılamazsa, imza tutmazsa ya da güncel değilse doğrudan abuse.ch ve ClamAV'a geçilir. Aynayı kapatmak için `%ProgramData%\DivineGuard\settings.json` içine `"signatureServer": ""` yazılır.
- **Auth-Key** (isteğe bağlı): ayna kullanılamadığında doğrudan abuse.ch'den indirmek için. Ücretsiz, https://auth.abuse.ch/ adresinden alınır. Arayüzde Ayarlar'dan veya `divineguard update --auth-key <ANAHTAR>` ile verilir.
- **Son 48 saat listesi** saatte bir çekilir ve veritabanına eklenir; veritabanı her gün yeni zararlılarla büyür.
- **Tam liste** (yaklaşık 235 MB) ilk kurulumda ve birkaç günde bir aynadan iner. abuse.ch sunucusundan doğrudan indirmek zordur: sunucu bağlantıyı 30 saniyede keser, sık denemeye 429 (istek sınırı) döner. Güncelleyici doğrudan indirmeyi en fazla 24 saatte bir dener; aynada tam liste yoksa aynadaki son 48 saati yükler.
- **Özel imzalar:** `%ProgramData%\DivineGuard\signatures\custom.txt` dosyasına `sha256 TehditAdı` satırları eklenir.

## Komut satırı

```powershell
divineguard info                                        # imzalar + servis durumu
divineguard selftest                                    # EICAR öz-sınaması (diske yazmaz)
divineguard scan <klasör> [--all] [--quarantine]
divineguard update [--full|--recent] [--auth-key <ANAHTAR>]
divineguard quarantine list
divineguard quarantine restore <kimliğin-başı>          # geri yükler ve izin listesine ekler
divineguard quarantine delete <kimliğin-başı>
divineguard history                                     # son tespitler
divineguard allow <dosya...>                            # yanlış alarmı izin listesine ekler (yönetici)
divineguard appcontrol status                           # App Control ve Defender durumu
divineguard appcontrol inventory [klasör...]            # kurulu programları tarayıp onaylar
divineguard exclude list | add <yol...> | remove <yol...> # tarama dışında bırakılanlar (yönetici)
divineguard pause <dakika|0> / divineguard resume       # korumayı duraklat / sürdür
divineguard upgrade                                     # DivineGuard'ın yeni sürümünü şimdi denetle ve kur (yönetici)
```

Servis çalışıyorsa `update` güncellemeyi servise yaptırır. Çıkış kodları: 0 = temiz, 1 = tehdit, 2 = hata, 3 = yalnızca şüpheli (`appcontrol inventory`). Test için veri klasörü `DIVINEGUARD_DATA` ortam değişkeniyle değiştirilebilir.

## Sıradaki adımlar

1. App Control: arayüzde durum ve "engellendi, taranıyor" bildirimi
2. Web koruması (zararlı alan adlarını engelleme)
3. Bellek kullanımını azaltma (tepsi simgesini ayrı küçük programa ayırma)

## Test

```powershell
dotnet test
```

Gerçek zararlı kullanılmaz; EICAR test dizesi bellekte üretilir, "zararlı" örnekler testte işaretlenmiş zararsız dosyalardır.
Arayüz ekran görüntüleri için: `DivineGuard.exe --render <klasör>`.

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- **İmzalanan dosyalar:** Yalnızca bu depodaki kaynak koddan GitHub Actions ile derlenen sürümler ([`.github/workflows/release.yml`](.github/workflows/release.yml)). İmzalanan dosyalar DivineGuard'ın kendi programları ve kurulum betikleridir.
- **İmzalanmayan dosyalar:** Derin tarama motorunun ClamAV kütüphaneleri pakette yer almaz. Kurulum sırasında clamav.net'ten indirilir ve Cisco Talos'un yayımladığı SHA-256/GPG imzasıyla doğrulanır.
- **Onay:** Her sürüm, imzalanmadan önce bir onaylayıcı tarafından SignPath'te elle onaylanır.
- **Ekip rolleri:**
  - Committers and reviewers: [ozgunokan](https://github.com/ozgunokan)
  - Approvers: [ozgunokan](https://github.com/ozgunokan)
- Ekibin tüm üyeleri GitHub ve SignPath hesaplarında iki adımlı doğrulama kullanır.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

DivineGuard telemetri göndermez, taradığı dosyaları veya bunların içeriğini hiçbir yere yüklemez. Yalnızca virüs veritabanını indirmek için şu adreslere bağlanır:

| Adres | Ne için | Ne gönderilir | Kapatma |
|---|---|---|---|
| `divineguard-sign.go.altare.global` | İmza aynasından MalwareBazaar ve ClamAV imzalarını indirmek (Altare'de barındırılır) | Standart indirme isteği; anahtar ya da kimlik gönderilmez | `settings.json` içinde `"signatureServer": ""`; ya da Ayarlar > kontrol aralığı 0 |
| `mb-api.abuse.ch` | Ayna kullanılamazsa MalwareBazaar hash listesini doğrudan indirmek | Kullanıcının girdiği abuse.ch Auth-Key (abuse.ch bunu şart koşar) | Ayarlar > kontrol aralığı 0 (otomatik güncelleme kapalı); elle güncelleme yalnızca istenince |
| `database.clamav.net` | Ayna kullanılamazsa derin tarama imzalarını doğrudan indirmek | Standart indirme isteği (sürüm bilgisi) | Ayarlar > Derin tarama kapalı |
| `www.clamav.net` | Yalnızca kurulumda motor paketini indirmek | Standart indirme isteği | `install-service.ps1 -SkipEngine` |
| `api.github.com`, `github.com` | DivineGuard'ın yeni sürümünü denetlemek ve indirmek (6 saatte bir) | Standart istek (`User-Agent: DivineGuard-Updater/<sürüm>`) | Ayarlar > Otomatik güncelleme kapalı |

Bu hizmetlerin kendi gizlilik politikaları:
- [abuse.ch](https://abuse.ch/privacy-policy/)
- [Cisco (ClamAV)](https://www.cisco.com/c/en/us/about/legal/privacy-full.html)

## Lisans

DivineGuard [GNU General Public License v2.0](LICENSE) (GPL-2.0-only) ile lisanslanmıştır.

Hazır YARA kuralları ReversingLabs'e aittir ve MIT lisanslıdır (`rules/reversinglabs/LICENSE`).

Derin tarama motoru ClamAV® kütüphanesini (libclamav, GPLv2) kullanır; ClamAV, Cisco Systems, Inc.'in tescilli markasıdır. ClamAV'ın ve bağımlılıklarının lisans metinleri kurulumdan sonra `engine\COPYING.txt` ve `engine\licenses\` içindedir.
