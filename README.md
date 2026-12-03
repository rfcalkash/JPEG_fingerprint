# jpegfp — извлечение отпечатка JPEG

Метод: Хатунцев Н.А., Лизоркин А.М., «Метод доказывания неизменности фотоизображений…», ТиПСЭ №3 (35), 2014.
Утилита только **извлекает** отпечаток и печатает JSON. Сравнение, база и вердикты — в отдельных утилитах.

## Сборка и запуск
    cmake -S . -B build && cmake --build build        # зависимостей нет (stb_image.h рядом)
    build/jpegfp [-r] [--pretty] [--with thumb-sim,raw] [--no-timestamp] PATH...

Вывод — NDJSON (запись на строку), контракт — `jpegfp.schema.json`. Код возврата: 0 — ок, 1 — были ошибки по файлам
(записи `status:"error"`), 2 — неверный вызов.

## Что в записи
- `fingerprint.params` — 8 параметров (dqt, dht, dqt_thumbnail, dht_thumbnail, exif, segments, exif_layout, makernote):
  `status` (ok/absent/partial/heuristic), `hash`, `size_bytes`, у текстовых — `canonical`.
- `fingerprint.digest.full` — ключ точного совпадения; `digest.params` — то же без размеров изображения и эскиза.
  Оба = SHA-256 от строки `jpegfp-fp/N\n` + `<ключ>:<хэш>\n` по 8 параметрам [+ `dim:WxHxTWxTH\n` для full].
- `claimed` — марка/модель/ПО из EXIF (не проверено), `descriptors` — справочные атрибуты, `diagnostics` — флаги и предупреждения.
- `analysis.thumbnail` (только `--with thumb-sim`) — справочное сходство эскиза с изображением, в отпечаток не входит.

## Версионирование
- `format` — форма JSON. `spec` — правила извлечения и нормализации: **любое** изменение разбора EXIF/MakerNote,
  нормализации раскладки или набора параметров меняет хэши и требует нового `spec`. Записи с разными `spec` не сравнивать.

## Тесты
    python3 testdata/make_testdata.py            # пересоздать синтетические JPEG (нужен Pillow); результат закоммичен
    sh testdata/run_golden.sh build/jpegfp  # вывод == testdata/expected.ndjson
    build/jpegfp --no-timestamp --with thumb-sim testdata | python3 testdata/validate_schema.py
