# cra-kit kullanım kılavuzu

cra-kit, bir firmware ekibinin AB Siber Dayanıklılık Yasası ((AB) 2024/2847 sayılı
Tüzük) için kanıt toplamasına yardım eder. Yazılım malzeme listesi (SBOM) üretir,
bileşenler için bilinen güvenlik açığı kayıtlarını arar, her sorusu Tüzüğe atıf
yapan bir anketi yürütür ve bir rapor yazar.

**Ne yapmaz.** Hukuki tavsiye vermez ve bir ürünün Tüzüğü karşıladığını hiçbir
zaman söylemez. Hangi kanıtı gösterdiğinizi ve kanıtın nerede eksik olduğunu
kaydeder. Gösterdiğiniz belgeleri okumaz ve değerlendirmez.

## 1. Kurulum

Ubuntu 24.04, Python 3.11 ya da üstü, git.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # PDF rapor için '.[pdf]' (sistemde Pango kütüphanesi gerekir)
```

Mesajlar İngilizce ya da Türkçedir: `export CRA_KIT_LANG=tr`.

## 2. Projenizde iki dosya

`cra-kit.yaml` (zorunlu):

```yaml
product:
  name: sample-sensor
  version: "1.0.0"
  manufacturer: Example Devices Ltd.
```

`cra-kit init <proje>` iki dosyayı da sizin için yazar: ürün bilgilerini sorar
ve üçüncü taraf koda benzeyen dizinleri (`third_party`, `vendor`, `Middlewares`
ve benzerlerinin altındakileri) doğrulanacak, tamamlanacak ya da silinecek
adaylar olarak listeler. Var olan bir dosyayı hiçbir zaman değiştirmez.

```sh
cra-kit init . --name sample-sensor --product-version 1.0.0 --manufacturer "Example Devices Ltd."
```

`cra-components.yaml` (isteğe bağlı): cra-kit'in tespit edemediği üçüncü taraf
kodlar ve tespit ettiklerine yapılan düzeltmeler. Gömülü C'de kütüphaneler çoğu
zaman kaynak olarak kopyalanır; bu yüzden bileşenlerin çoğu genellikle bu
dosyadan gelir.

```yaml
schema_version: 0
components:
  - name: cJSON                 # zorunlu
    version: "1.7.18"           # tırnak içinde yazın: YAML 1.10'u 1.1 diye okur
    path: src/third_party/cjson # projedeki dizin; girdiyi derleme kanıtına bağlar
    license: MIT                # SPDX ifadesi; diğer lisanslar için LicenseRef-<ad>
    supplier: "Organization: Dave Gamble"
    download_location: https://github.com/DaveGamble/cJSON
    purl: pkg:github/DaveGamble/cJSON@v1.7.18
    comment: 2023'te kopyalandı, değiştirilmedi.
```

Tespit edilen bir bileşenle aynı adı taşıyan ya da `path` değeri onu kapsayan bir
girdi, tespit edilen değerlerin yerine geçer. Sürümü ya da tanımlayıcısı olmayan
bileşen de listelenir: "bilinmiyor" ve "eşleşmedi" olarak. Herkese açık olmayan
kod için `purl` yazmayın: beyan ettiğiniz `purl` herkese açık sayılır ve depo
adresi OSV'ye gönderilir (bkz. bölüm 5).

## 3. Derlemeyi hazırlayın, sonra `cra-kit sbom`

cra-kit derlemenizi hiçbir zaman kendisi çalıştırmaz ve bu adımda ağa çıkmaz.
Derleme araçlarının yazdıklarını okur.

**Zephyr** (3.7 LTS ve 4.x):

```sh
# prj.conf: CONFIG_BUILD_OUTPUT_META=y
west spdx --init -d build          # derlemeden önce
west build -b <kart> -d build .
west spdx -d build --analyze-includes
cra-kit sbom . -o product.spdx.json
```

- Uygulama bir git deposu olmalı ve Zephyr çalışma kopyası sürüm etiketini
  taşımalıdır; aksi hâlde Zephyr'in sürümü ve tanımlayıcısı boş kalır.
- `--analyze-includes`, yalnızca başlık dosyalarıyla kullanılan modüllerin
  (CMSIS, HAL'ler) listeye girmesini sağlar.
- Yalnızca derlemenin en az bir dosyasını kullandığı modüller listelenir.
- `build/spdx` yoksa `west manifest --resolve > west-resolved.yml` verin: o zaman
  manifestteki her proje "beyan edildi, doğrulanmadı" olarak listelenir.

**CMake (örneğin FreeRTOS):**

```sh
mkdir -p build/.cmake/api/v1/query && touch build/.cmake/api/v1/query/codemodel-v2
cmake -S . -B build
cra-kit sbom . -o product.spdx.json
```

cra-kit git submodule'lerini ve tanıdığı kütüphanelerin kopyalarını sürüm
makrolarından bulur (FreeRTOS-Kernel, lwIP, CMSIS-Core, STM32F4 HAL). Bir
bileşenin dosyalarından biri yürütülebilir bir hedefe aitse bileşen "derlendi"
sayılır. Yapılandırma sırasında indirilen kod (FetchContent) bir uyarıyla
bildirilir; bunu `cra-components.yaml` içinde beyan edin.

**Makefile projeleri:** okunacak derleme bilgisi yoktur. Submodule'ler ve bilinen
kütüphaneler bulunur; geri kalan her şeyi `cra-components.yaml` içinde beyan edin.

SBOM, SPDX 2.3 JSON biçimindedir. `tools/validate-spdx.sh product.spdx.json`
komutu onu resmi SPDX doğrulayıcısıyla denetler (Java gerekir). CycloneDX okuyan
araçlar için aynı içerik CycloneDX 1.6 JSON olarak da yazılabilir; cra-kit'in
sonraki adımları SPDX dosyasını okur.

```sh
cra-kit sbom . --format cyclonedx -o product.cdx.json
```

## 4. `cra-kit vulns`

```sh
cra-kit vulns product.spdx.json --dry-run   # ne gönderileceğini gösterir; hiçbir şey göndermez
cra-kit vulns product.spdx.json             # product.vulns.json dosyasını yazar
cra-kit vulns product.spdx.json --offline   # yalnızca yerel önbellek (~/.cache/cra-kit)
```

Her bileşen için şu durumlardan biri çıkar:

| Durum | Anlamı |
|---|---|
| kayıt var | NVD ya da OSV bu tanımlayıcı için kayıt listeliyor. Her kaydın ürününüze uygulanıp uygulanmadığını ve istismar edilebilir olup olmadığını siz değerlendirirsiniz. |
| kayıt yok | NVD tanımlayıcıyı tanıyor ve hiçbir şey listelemiyor. Bu, güvenlik açığı olmadığının kanıtı değildir. |
| eşleşmedi | Sorgulanabilecek bir tanımlayıcı yok (CPE yok, CPE'yi NVD tanımıyor, herkese açık depo yok). |
| eksik sorgu | Taramanın yalnızca bir kısmı yapılabildi. |

NVD API anahtarı yoksa tarama NVD istekleri arasında altı saniye bekler (bileşen
başına iki istek). `CRA_KIT_NVD_API_KEY` değişkeninde bir anahtar varsa on kat
hızlanır. Yanıtlar 24 saat önbellekte tutulur (`--max-age`).

### Değerlendirmenizi kaydetmek: `cra-kit triage`

Bir tarama tek bir bileşen için onlarca kayıt listeleyebilir. `cra-kit triage`,
her biri için kararınızı `cra-triage.yaml` dosyasında tutar:

```sh
cra-kit triage product.vulns.json --triage cra-triage.yaml    # listelenen her kayıt için bir girdi ekler
cra-kit triage product.vulns.json --triage cra-triage.yaml --vex product.openvex.json
```

Dosyayı düzenleyin: `status` alanını `under_investigation`, `not_affected`
(`justification` ya da `impact_statement` ile), `affected` (`action_statement`
ile) ya da `fixed` yapın. Yeni bir taramadan sonra komutu yeniden çalıştırın:
yeni kayıtlar `not_assessed` olarak eklenir, kararlarınız korunur. `--vex`,
karar verilmiş kayıtları OpenVEX 0.2.0 belgesi olarak yazar (dosyada `author`
gerekir); değerlendirilmemiş kayıtlar dışa aktarılmaz. cra-kit kararlarınızı
kaydeder ve raporda sizin beyanınız olarak gösterir; karar vermez ve denetlemez.

## 5. Makinenizden ne çıkar

Ağı yalnızca `cra-kit vulns` kullanır ve yalnızca şunlar için:

- **NVD:** CPE adları (`cpe:2.3:o:zephyrproject:zephyr:3.7.2` gibi herkese açık
  ürün tanımlayıcıları).
- **OSV:** herkese açık olduğu bilinen depoların adresi ve sürüm etiketi: sizin
  ya da bir Zephyr `module.yml` dosyasının beyan ettikleri ve gözden geçirilmiş
  bir upstream proje listesi. cra-kit'in kendi türettiği bir depo adresi (kendi
  submodule'ünüz, özel bir Zephyr fork'u) hiçbir zaman gönderilmez.
- **EUVD:** herkese açık iki liste indirilir; ürününüz hakkında hiçbir şey
  gönderilmez.

Hiçbir zaman gönderilmeyenler: kaynak kod, dosya yolları, arama metni olarak
bileşen adları, commit kimlikleri, ürününüzün ya da şirketinizin adı. Tam listeyi
`--dry-run` gösterir.

## 6. `cra-kit assess`

```sh
cra-kit assess -i --answers answers.yaml     # etkileşimli; istediğiniz an bırakıp sürdürün
cra-kit assess --answers answers.yaml        # answers.assessment.json dosyasını yazar
```

Her soru, dayandığı Madde ya da Ek bendini ve resmi İngilizce metinden bir
alıntıyı gösterir. Cevabınız bir kanıt durumudur (belgelenmiş, kısmi, yok,
bilinmiyor) ve kanıt olan belgenin adını verirsiniz. "Uygulanamaz" seçeneği
yalnızca Tüzük metninin koşullu olduğu yerlerde sunulur ve bir neden ister.
Kapsam soruları beyanınızı kaydeder; cra-kit bunlardan bir sonuç çıkarmaz.

## 7. `cra-kit report`

```sh
cra-kit report --sbom product.spdx.json --vulns product.vulns.json \
  --assessment answers.assessment.json --triage cra-triage.yaml --pdf -o report/
```

Raporu İngilizce ve Türkçe olarak Markdown ve HTML biçiminde, `--pdf` ile ayrıca
PDF olarak yazar. Beyanlarınızı, hüküm bazında kanıtları ve eksikleri, bütün
bileşenleri ve bütün güvenlik açığı kayıtlarını, verinin alındığı tarihle
birlikte listeler; `--triage` verilirse her kaydın yanında triyaj kararınız da
yer alır. Üç girdi aynı ürünü ya da aynı SBOM'u anlatmıyorsa uyarır.

## 8. Akılda tutulacak sınırlar

- Bileşenler derleme bilgisinden ve küçük bir bilinen kütüphane tablosundan
  bulunur; geri kalanı beyan edilmelidir. cra-kit ikili (binary) analiz yapmaz.
- Güvenlik açığı kayıtları yalnızca tanımlayıcı ve sürümle eşlenir. Üreticinin
  geri taşıdığı düzeltmeler ya da derlemediğiniz kod hesaba katılmaz.
- Anket, üreticinin Madde 13, 14, 28, 30, 31 ve 32 ile Ek I, II ve VII'deki
  yükümlülüklerini kapsar. İthalatçı ve dağıtıcıların yükümlülükleri kapsam
  dışıdır.
- Türkçe soru metinleri çeviridir; İngilizce alıntılar resmi metindir.
