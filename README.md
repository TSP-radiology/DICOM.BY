<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/dicom-by-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/dicom-by-logo.svg" />
    <img alt="DICOM.BY" src="docs/brand/dicom-by-logo.svg" height="52" />
  </picture>
</p>

<h3 align="center">Контрольная граница между медицинским архивом и внешним миром (DICOM PS 3.15 + OCR пикселей + Fail-Closed допуск)</h3>

<p align="center">
  <a href="https://dicom.by/"><b>dicom.by</b></a> •
  <a href="https://dicom.by/en/"><b>English (/en/)</b></a> •
  <a href="https://dicom.by/get-key/"><b>Получить бесплатный ключ</b></a> •
  <a href="#быстрый-старт-windows">Скачать для Windows</a> •
  <a href="#таблица-знаменателей-s6b-blind-test-и-g5m">Метрики и формулы S6B</a> •
  <a href="SECURITY.md">Безопасность</a>
</p>

<p align="center">
  <img alt="Ядро" src="https://img.shields.io/badge/core-3.3.0%20(Vision%202.0%20%C2%B7%20Studio%203.0%20%C2%B7%20C%2B%2B17)-0f172a?style=flat-square" />
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-3.3.0%20(RU%20%7C%20EN%20%C2%B7%20Win%20Setup%20%2B%20Portable%20ZIP%20%2B%20macOS%20arm64)-0d9488?style=flat-square" />
  <img alt="Лицензия" src="https://img.shields.io/badge/license-Free%20Registered%20%2B%20MIT%20Verify-0284c7?style=flat-square" />
  <img alt="Стандарт" src="https://img.shields.io/badge/DICOM-PS3.15%202026e%20%2B%20PS3.2-0f172a?style=flat-square" />
  <img alt="Подпись" src="https://img.shields.io/badge/Manifest-Ed25519%20Signed-0f766e?style=flat-square" />
</p>

---

**DICOM.BY** — система контролируемого выпуска медицинских изображений на **C++17 + ONNX Runtime** для рабочего места врача, лаборанта или исследователя **без облачной передачи исследований**. Неизвестное не считается безопасным, непроверенное не выдаётся за доказанно чистое, а результат по каждому файлу оформляется проверяемым решением (`PROVEN`, `SCREENED`, `REVIEW` или `REFUSED`).

Этот репозиторий служит **открытым центром доверия и воспроизводимости DICOM.BY**: здесь публикуются бинарные релизы Windows (`Setup.exe` и портативный `Desktop-*-win-x64.zip`), памятка врачу по работе в Studio [`docs/STUDIO_DOCTOR_MEMO.pdf`](docs/STUDIO_DOCTOR_MEMO.pdf) ([`.md`](docs/STUDIO_DOCTOR_MEMO.md)), памятка по установке для врача и ИТ-службы [`docs/INSTALL_MEMO.md`](docs/INSTALL_MEMO.md), нормативный паспорт совместимости [`docs/DICOM_CONFORMANCE_STATEMENT.md`](docs/DICOM_CONFORMANCE_STATEMENT.md) (`NEMA PS3.2`), регламент ключей [`docs/KEY_LIFECYCLE_AND_PROVENANCE.md`](docs/KEY_LIFECYCLE_AND_PROVENANCE.md), нормативная матрица [`standard/admission_v12.json`](standard/admission_v12.json) (`610 + 16`, а также архивные [`standard/admission_v11.json`](standard/admission_v11.json), [`standard/admission_v10.json`](standard/admission_v10.json), [`standard/admission_v9.json`](standard/admission_v9.json), [`standard/admission_v8.json`](standard/admission_v8.json), [`standard/admission_v7.json`](standard/admission_v7.json), [`standard/admission_v6.json`](standard/admission_v6.json), [`standard/admission_v5.json`](standard/admission_v5.json)), открытые таблицы [`standard/annex_e.json`](standard/annex_e.json), [`standard/attribute_policy_v1.json`](standard/attribute_policy_v1.json), [`standard/private_safe_v2.json`](standard/private_safe_v2.json), протокол [`docs/GATES.md`](docs/GATES.md), [`SBOM.cdx.json`](SBOM.cdx.json), подписанный **Ed25519** реестр [`RELEASE_MANIFEST.json`](RELEASE_MANIFEST.json) (v2.3), открытый верификатор [`verify/dicom_by_verify.py`](verify/dicom_by_verify.py) (MIT) и воспроизводимые стенды [`benchmarks/`](benchmarks/) (`NCI TCIA 237` + открытое сравнение `bench_competitors.py` + протокол `MIDI-B Synthetic Validation`). Исходный код движка и веса внутренних моделей распространяются на условиях [`LICENSE`](LICENSE).

<p align="center">
  <img src="docs/images/desktop-ui.jpg" alt="Интерфейс DICOM.BY для Windows" width="760" />
</p>

## Ключевые особенности

- **Бесплатно для зарегистрированных пользователей (офлайн-ключ Ed25519):** получите бесплатный ключ на [**dicom.by/get-key/**](https://dicom.by/get-key/) и активируйте программу — далее обработка работает **полностью без интернета**. Опциональная проверка обновлений по HTTPS с `dicom.by` защищена криптографической подписью **Ed25519** и отключается в один клик для изолированных сетей.
- **Рабочее место врача и рентгенолаборанта (`DICOM-BY.exe` / `DICOM.BY.app`, v3.3.0, двуязычный интерфейс `RU | EN` + разделы «Клинический случай · Studio» и «📊 Кабинет ДРУ»):** три режима в одном окне — быстрое обезличивание всего исследования (вкл. умное открытие больничных CD/DVD-дисков в 1 клик **`💿 Открыть диск`** в обход папок встроенных вьюеров `Viewer / JRE / eFilm` и сшивку разбитых папок диска `09100000 + 09100001` с автопропуском `«— копия»`), **«📊 Кабинет ДРУ»** (двухуровневый аудит архивов отделения по `ICRP Publication 135` без копирования файлов `Δ == 0` и `0 ПДн`: Уровень 1 — медианы `P50` по моделям аппаратов, коллективная доза КТ `чел.-Зв` для формы `ДОЗ-3`, технические факторы оптимизации и 1-кликовая выгрузка стерильного эталона дозы `PNG`; Уровень 2 — мультицентровой расчёт национального ДРУ `P75` по ГР, КТ, МГ и РНД) и **«Клинический случай · Studio»** (тёмная диагностическая среда `Slate & Connected Case`, офлайн 3D-движки КТ `C1–S1 + LUNA16` и МРТ головного мозга `🧠 3D МРТ: LST-AI 3D nnU-Net + 4 зоны MAGNIMS PV/JC/SC/IT + Визит А↔Б`, вставка любого скриншота по `Ctrl+V` с очисткой `EXIF`, режим полноэкранного фокуса `[F]` на `98,8 %` площади окна, шторка приватности `[B]`, единая открытая строка из 15 инструментов без скрытых меню, 1-кликовый буфер обмена для Telegram **`📋 В буфер`** `Ctrl+Shift+C` с защитой от облачной синхронизации и истории `Win+V` и журнальный коллаж **`⊞ Коллаж A·B·C·D`** `2×2` с `1:1` досмотром пикселей до сжатия, визуальный CapCut-таймлайн диапазона срезов `А ─── Б` с сохранением чистых видеоклипов **MP4 H.264** без рамок в 1 клик, очистка описаний `.docx / .txt / фото бланков` и двусторонняя интерактивная привязка фраз к стрелкам на снимках `[🔗]`, сборка автономного разбора **`КЛИНИЧЕСКИЙ_РАЗБОР.html`** с **`❓ Режимом клинической загадки`**, готового архива **`🌐 Пакет для Radiopaedia.org`** (`Stacks + Key Images`), иллюстраций `PNG`, вырезок **Sub-Series DICOM ZIP `ΔHU = 0` + `DICOMDIR`**, открытого пакета `case.json v1.0`, а также изолированный ИИ-шлюз **`AI-Diagnostic`** со строго отдельным ключом квоты `ai_gateway.lic` и живым счётчиком исследований). Поддерживает мультивендорную устойчивость к парку аппаратов РБ/СНГ/КНР/ЕС/США (**ANKE**, **Siemens**, **GE**, **Canon/Toshiba**, **Fuji/Agfa CR**, **УП «АДАНИ»**, **НПО «ДРАЙВ»**, **UIH**, **Neusoft**, **Mindray**, **Wandong**, **SonoScape**, **Hitachi**, **Esaote**, `174` производителя и `533` модели), 3-эшелонированную защиту `OFFIS DCMTK 3.7.1` от `CVE-2026-44031` (`DGM_StoreBitPreserving` + `prescan_buffer SQ <= 32`), ускоренный в `3,7 раза` 8-поточный `LeakDetector` (`CVE-2019-11687`, `VR=UN/OB/OW`, `(0042,0011)`), блокировку ключей в ОЗУ `VirtualLock/mlock`, двойной досмотр принтскринов `Secondary Capture` и экстренных исследований без `PatientID`, режим научной когорты (`SUBJ-001…` + `КОГОРТА_РЕГИСТР.xlsx/.csv` с раздельным ключом соответствия по п. 5 Инструкции Минздрава № 64), пакетную домаскировку карантина (`_quarantine`), печатный `ПАСПОРТ_ВЫГРУЗКИ.html`, локальный мост `127.0.0.1:11115` (`AE Title: DICOM_BY`) к `Magnetar`, `RadiAnt`, `Weasis`, `Inobitec`, `Vidar`, `Horos` и `OsiriX`, сохранение реальной даты исследования (`PS3.15 113106`) и единый код случая (`--subject-id`). Поставляется для **Windows x64** (`Setup.exe` + портативный `DICOM-BY-Desktop-3.3.0-win-x64.zip`, `Microsoft.VC143.CRT` `14.44` + `ONNX Runtime 1.22.1 CPU x64` без зависимости от `dxcore.dll` для совместимости с Windows 10 LTSC 1809 / Server 2019) и **macOS Apple Silicon `M1–M4`** (`arm64`, `.dmg` + `Ed25519`).
- **Нулевой уровень утечек HIPAA (`0 / 567 859`) и `0 / 343 583` `<text_removed>` на CBIIT MIDI-B Validation (`23 921` DICOM, `98,25 %` инст. / `98,74 %` сер.), `Vision 2.0`, `PS3.15 2027a` и `Zero-Training Temporal Residual Guard`:** чтение микрошрифта `5–9 px` по периметру 4K-маммограмм (`1:1 Margin Strip`), защита маркеров `SWU`, `fail-closed REVIEW` на нечитаемом размытии, `PixelMaskDecoder` INT8 QDQ, независимый физический аудит статичных остатков поверх матриц `min/max` кинопетли/серии (`Temporal Residual Guard`), опережающие защиты `CP-2625` / `CP-2632` / `CP-2634`, рекурсивное обезличивание `DICOM SR` и `DicomEtaNER-v1`.
- **Боевой допуск PACS `Fail-Closed` (`standard/admission_v12.json`, `Zero-Recompression Bitstream Pass-Through` + `Evidence 2.0 DECT/VMI`):** `610` проверенных пиксельных комбинаций (включая вещественные 32-битные IEEE-754 `FloatPixelData` `Parametric Map .30` по полному профилю `PS3.3 A.75`, томосинтез молочной железы `.13.1.3`, 3D-КЛКТ `.13.1.2`, `Enhanced CT/MR/XA/XRF/PET` и контролируемые `JPEG/J2K Lossy` с пометкой `source_lossy`) + `16` пар SR/KO/RRDSR-документов при детерминированном отказе `REFUSED (код 11)` на видеокодеках, 3D-объёмах УЗИ `.6.2`, скрытых битах `>HighBit` и `ModalityLUTSequence`.
- **Независимый контроль целостности и воспроизводимые стенды (`verify/`, `benchmarks/`):** `.deid.json` с HMAC-SHA-256, `gateway_audit.jsonl.head.json`, автоматический прогон `NCI TCIA 237` на `windows-latest` CI, сравнительный бенчмарк [`benchmarks/bench_competitors.py`](benchmarks/bench_competitors.py) и отчёты [`benchmarks/reports/3.3.0/`](benchmarks/reports/3.3.0/).

---

## Быстрый старт и контролируемое развёртывание (Windows)

Краткая печатная памятка врача по работе со снимками и Studio — в [`docs/STUDIO_DOCTOR_MEMO.pdf`](docs/STUDIO_DOCTOR_MEMO.pdf), памятка по установке и для службы ИТ / ИБ — в [`docs/INSTALL_MEMO.md`](docs/INSTALL_MEMO.md) и на [**dicom.by/install/**](https://dicom.by/install/).

1. Получите бесплатный регистрационный ключ на странице [**dicom.by/get-key/**](https://dicom.by/get-key/).
2. Скачайте **`DICOM-BY-3.3.0-Setup.exe`** (установщик в профиль пользователя без прав администратора) или **`DICOM-BY-Desktop-3.3.0-win-x64.zip`** (портативный архив — распаковать в любую папку и запустить `DICOM-BY.exe`), либо сборку macOS Apple Silicon `M1–M4` (Preview, публикуется отдельно на [dicom.by](https://dicom.by/)) и манифесты со страницы [**Releases**](../../releases) (или с [dicom.by](https://dicom.by/)).
3. **Обязательная проверка целостности до запуска:** пакет пока не подписан коммерческим сертификатом OV/EV Authenticode; в медицинских организациях установка выполняется централизованно (с правилом хэша в `AppLocker / WDAC / KES`) после криптографической сверки `Ed25519` и `SHA-256` без обучения персонала ручному обходу системных предупреждений:
   ```powershell
   python verify/dicom_by_verify.py --manifest windows-x64.json --evidence RELEASE_MANIFEST.json --admission standard/admission_v12.json --docs-dir docs --sbom SBOM.cdx.json
   Get-FileHash .\DICOM-BY-3.3.0-Setup.exe -Algorithm SHA256
   Get-FileHash .\DICOM-BY-Desktop-3.3.0-win-x64.zip -Algorithm SHA256
   ```
4. Установите программу и вставьте выданный ключ `DICOMBY-1....` — после этого подключение к сети не требуется.
5. Перетащите папку исследования, `ZIP`-архив или `CD/DVD`-диск и нажмите **«Начать обезличивание»**.

---

## Desktop Free vs Gateway Pro

| Возможность | Desktop Free (`3.3.0`, бесплатно по ключу) | Gateway Pro / OEM (`3.3.0`, коммерческая лицензия) |
|---|---|---|
| Настольное приложение, Studio и Кабинет ДРУ (`DICOM-BY.exe` Win x64 Setup + Portable ZIP / `DICOM.BY.app` macOS `M1–M4`, `3.3.0`) | Бесплатно (офлайн-ключ Ed25519) | Включено |
| Автономное CLI-ядро (`dicom-anon`, `3.3.0`, `Vision 2.0 + Studio 3.0 + Кабинет ДРУ + DCMTK 3.7.1 + PS3.15 2027a`) и верификатор (`dicom-verify`) | В составе установки | Включено |
| Открытый независимый верификатор и стенд `NCI TCIA 237` (`verify/`, `benchmarks/`) | Открытый код (`MIT`) | Открытый код (`MIT`) |
| **`DICOM.BY Gateway Pro`** (PACS `C-STORE SCP/SCU`, нативный DICOM mTLS, AI Return Re-bind `SC/SR → PACS`, служба Windows SCM, очередь `_retry`, аудит-цепь) | — | Коммерческая лицензия |
| **OEM / SDK-встраивание** и **Пакет внедрения** (GPO, SLA, протокол пилота) | — | По договору |

---

## Таблица знаменателей (`S6B-BLIND-TEST`, `S7B-BLIND-TEST-100` и `S7C` после вскрытия)

Слепой контрольный прогон замороженного релиза **`1.0.0` (`S7B-BLIND-TEST-100`, `30.11.2026`, `admission_v8`, до вскрытия Test)** на закрытом корпусе **MIDI-B Synthetic Test** (`29 596` DICOM, `428` серий, `29 448` выдано / `110` `REVIEW` / `38` `REFUSED`, `0` ошибок движка):
- **`К1` (охват):** `4 / 428` серий с невыданным объектом (`0` аварий) — **`PASS`**;
- **`К3` (счёт `all`):** **`97,87 %`** инстансов (`7 865 109 / 8 035 948`), **`98,21 %`** серий (`175 618 / 178 820`; `released`: `96,79 %` / `51,66 %`) — **`PASS`**;
- **`К2` (безопасность на выданных):** `27 / 27` `<pixels_hidden>` (`0` наружу), `0` сбоев дат/UID, но **`1 / 1 467` `HIPAA-B`** (`(0020,4000) Image Comments`) и **`7 / 432 468` `<text_removed>`** (`9` в `all`) — **`FAIL`** (строгий нулевой порог); `К4 dciodvfy` не запускался (**`Unknown`**); `К5` соблюдено (**`PASS`**).
- **Разбор после вскрытия Test и не-слепой перепрогон `1.0.1` (`S7C`, не является слепым):** вскрытие показало `0` реальных ПДн в единственном `HIPAA-B` (выход `<venous>` совпал по подстроке `'e' in 'venous'` в скрипте CBIIT), реальный дефект `121014`/`121015` в `DICOM SR`, и позволило добавить `259` PTKB Private Creators и CID 4021. На вскрытом Test (`S7C`, **не слепой**) `1.0.1` показал `98,06 %` / `98,34 %`, `0 / 697 264` HIPAA на выдаче и `0 / 432 468` `<text_removed>`; на открытом `MIDI-B Validation` (`23 921` DICOM) — **`98,25 %`** инстансов / **`98,74 %`** серий, **`0 / 567 859`** HIPAA и **`0 / 343 583`** `<text_removed>`.

Исторический слепой прогон ядра `0.4.0` (`admission_v5`, `S6B-BLIND-TEST`) на **MIDI-B Synthetic Test** (`29 660` валидных DICOM, `428` серий, `322` пациента; полный протокол — на [dicom.by/evidence/](https://dicom.by/evidence/)):

- **Итоги маршрутизации:** **`28 605`** выпущено (`SCREENED`/`PROVEN`), **`953`** переведено в `_quarantine` (`REVIEW`), **`102`** отклонено структурными фильтрами (`4` серии со сбойным `(0004,1500)`, обрывом до EOF или `HighBit`; **`0` отказов по таблице форматов `admission_v5`**), ошибок движка — **`0`**.

| Метрика | Формула и числитель / знаменатель | Результат | Что измеряет |
|---|---|---|---|
| **Доля проверок серий (`all`)** | `174 801 / 178 820` (по всем 428 сериям) | **`97,75 %`** | Включены все обработанные объекты, включая карантин `REVIEW` и 4 серии со структурным `REFUSED` |
| **Доля проверок серий (без `REFUSED`)** | Исключены 4 серии со структурным отказом (остаётся 424 серии) | **`98,16 %`** | Точность обработки по всем допустимым сериям корпуса |
| **Доля проверок объектов (`all`)** | `7 864 280 / 8 035 948` | **`97,86 %`** | Доля пройденных проверок ключа на уровне отдельных инстансов |
| **Доля выпущенных наружу (`released`)** | Только каталог автовыпуска (`28 605` файлов; 953 `REVIEW` отсутствуют) | **`80,79 %`** сер. / **`95,26 %`** инст. | Показывает цену осознанной остановки спорных случаев в `_quarantine` (без серий `REVIEW`/`REFUSED` — **`98,20 %`**) |
| **Новые ошибки `dciodvfy`** | Снижение с `39` на `298` контрольных объектах | **`0 / 298`** (`0 / 295`) | Отсутствие новых структурных нарушений стандарта DICOM |
| **Утечки скрытых пикселей** | `<pixels_hidden>` во внешней выдаче (`13` закрыто, `14` в `REVIEW`) | **`0`** | Ни один скрытый пиксельный PHI не попал в автовыпуск |
| **HIPAA на выдаче (`Z` vs `B`)** | `HIPAA_Z = 0 / 1 116 405`; сохранился **`1 / 697 264` `HIPAA-B`** | **К2 FAIL** (`HIPAA-B`) | Пропуск 1 элемента (`prev_cat = ['patient_address', 'comment']`) честно сохранён по протоколу K5 |
| **Сохранность клин. меток (`G5M` 0.4.0 → `G5R` 0.6.0)** | Истор. `0.4.0`: `872 / 1 101 = 79,2 %` (FAIL); `0.6.0 G5R`: **`864 / 1 037 = 83,3 %` (PASS)** | **`83,3 %` (PASS)** | При `100 %` скрытии PHI ≥ 12 px (`600/600`) и `0/731` чтений атакующим (`RED-1 A3`); в `0.9.1 Vision 1.1` дополнено спасением свинцовых/трафаретных маркеров `[Л]/[П]/R/L` |

---

## Независимая верификация и воспроизведение клинического прогона `NCI TCIA 237` (MIT)

Любая организация может проверить подлинность реестра доказательств [`RELEASE_MANIFEST.json`](RELEASE_MANIFEST.json), матрицы [`standard/admission_v12.json`](standard/admission_v12.json), нормативного паспорта [`docs/DICOM_CONFORMANCE_STATEMENT.md`](docs/DICOM_CONFORMANCE_STATEMENT.md), сертификатов `.deid.json`, защищённого хвоста журнала шлюза и **полностью воспроизвести прогон 237 клинических объектов `NCI TCIA Pseudo-PHI`** (`doi:10.7937/s17z-r072`, включая независимый аудит остаточных PHI на всех выданных объектах):

```bash
pip install cryptography pydicom numpy pillow
python verify/test_verify.py
python verify/dicom_by_verify.py --evidence RELEASE_MANIFEST.json --admission standard/admission_v12.json --policies-dir standard --docs-dir docs --sbom SBOM.cdx.json

# Загрузка 237 клинических объектов напрямую с публичного API NCI TCIA NBIA и полный прогон:
python benchmarks/fetch_tcia_cohort_237.py --manifest benchmarks/tcia_cohort_237_manifest.json --out-dir ./tcia_237
python benchmarks/run_clinical_and_matrix_093.py --bin-dir "C:/Users/<user>/AppData/Local/Programs/DICOM.BY" --verifier verify/dicom_by_verify.py --tcia-dir ./tcia_237 --manifest benchmarks/tcia_cohort_237_manifest.json --out-reports ./reports_210
python benchmarks/bench_competitors.py --bin-dir "C:/Users/<user>/AppData/Local/Programs/DICOM.BY" --tcia-dir ./tcia_237 --manifest benchmarks/tcia_cohort_237_manifest.json --out ./reports_210/competitors_210_report.json
```

Автоматический запуск этого же контура на нейтральном `windows-latest` раннере Microsoft опубликован в [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Правовые документы и источники

- [LICENSE](LICENSE) — условия Freeware (Desktop по ключу) + лицензия `MIT` для `verify/`, `benchmarks/` и открытых профилей `standard/admission_v5..v9.json`
- [docs/STUDIO_DOCTOR_MEMO.pdf](docs/STUDIO_DOCTOR_MEMO.pdf) ([`.md`](docs/STUDIO_DOCTOR_MEMO.md)) — одностраничная памятка врача по подготовке клинических случаев в режиме Studio
- [docs/INSTALL_MEMO.md](docs/INSTALL_MEMO.md) — памятка по установке и автономной активации для простого врача и службы ИТ / ИБ
- [docs/DICOM_CONFORMANCE_STATEMENT.md](docs/DICOM_CONFORMANCE_STATEMENT.md) — официальный паспорт соответствия DICOM (`NEMA PS3.2`)
- [docs/KEY_LIFECYCLE_AND_PROVENANCE.md](docs/KEY_LIFECYCLE_AND_PROVENANCE.md) — регламент жизненного цикла ключей `DPAPI` и родословной словарей
- [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md) — условия для `Desktop Free` и `Gateway Pro / OEM`
- [DATA_SOURCES.md](DATA_SOURCES.md) — происхождение словарей и таблиц (DICOM PS3.15/3.16, RadLex v2.1 adaptation, TCIA Data Usage Policy / PTKB, US Census 2010, OpenCorpora, bnkorpus, UCUM, Wikidata)
- [THIRD_PARTY.md](THIRD_PARTY.md) — перечень сторонних библиотек C++ в поставке Windows
- [SECURITY.md](SECURITY.md) — политика безопасности, подпись `Ed25519` и правила уведомления об уязвимостях
- [CHANGELOG.md](CHANGELOG.md) — история релизов
