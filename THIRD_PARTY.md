# Сторонние компоненты и модели DICOM.BY

Бинарные пакеты `DICOM.BY Desktop Free` распространяются бесплатно по условиям [LICENSE](LICENSE) (офлайн-регистрация `Ed25519`), а открытый верификатор `verify/` и открытые профили `standard/admission_v5..v8.json` — на условиях лицензии **MIT**. Используемые библиотеки и модели включены на условиях своих лицензий:

| Компонент | Назначение | Лицензия |
|---|---|---|
| **DCMTK** (`3.6.9`) | Чтение, валидация, DICOM TLS/mTLS и запись файлов DICOM PS 3.10/3.15 | BSD 3-Clause (`OFFIS`) |
| **OpenSSL** (`3.5.3`) | Криптография (HMAC-SHA256, SHA-256, Ed25519, DICOM TLS 1.2/1.3) | Apache-2.0 |
| **ONNX Runtime** (`1.22.0`) + `onnxruntime_providers_shared` | Локальный CPU/DirectML инференс детекторов OCR, `PixelMaskDecoder` и `DicomEtaNER-v1` (INT8) | MIT |
| **Microsoft DirectML** (`1.15.4`) | Опциональное аппаратное ускорение DirectX 12 GPU с откатом на ЦП | Microsoft Software License |
| **OpenCV** (`4.11.0` `core`, `imgproc`) | Подготовка и маскирование областей изображений | Apache-2.0 |
| **OpenJPEG** (`2.5.3`) | Декодирование JPEG 2000 | BSD 2-Clause |
| **Clipper2** (`1.5.4`) | Геометрия пересечений и слияние рамок OCR | Boost Software License 1.0 |
| **nlohmann/json** (`3.12.0`) | Работа с сертификатами `.deid.json`, манифестами и таблицами | MIT |
| **yaml-cpp** (`0.8.0`) | Загрузка клинических словарей `.yaml` | MIT |
| **zlib** (`1.3.1`) | Сжатие, упаковка `.xlsx` и потоки данных | Zlib License |
| **Microsoft Edge WebView2 SDK** (`1.0.2903.40`, `WebView2LoaderStatic`) | Встраиваемый интерфейс настольного приложения Windows | Microsoft Software License |
| **Microsoft.VC143.CRT** (`14.44.35112`) | Автономная среда исполнения Visual C++ x64 (без требования системного Redistributable) | Microsoft Distributable Code License |

Происхождение и лицензии моделей OCR (`PP-OCRv4`, `PP-OCRv5 Slavic`) и `DicomEtaNER-v1` включены в каталог `models/*/SOURCE.md` установленной поставки, а происхождение клинических словарей и таблиц описано в [DATA_SOURCES.md](DATA_SOURCES.md) и `tools/release/data_licenses/RadLex_License_v2.1.pdf`.
