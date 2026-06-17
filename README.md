# Submarine 🛰️

Утилита для специалистов по информационной безопасности: **пассивный сбор
поддоменов** из открытых источников (OSINT) + автоматический детект
**Subdomain Takeover**.


> **вдохновение:** команда
> [ProjectDiscovery](https://github.com/projectdiscovery) (subfinder).
> База отпечатков опирается на проект
> [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
> (EdOverflow и контрибьюторы).


## Установка

Зависимости можно поставить заранее:

```bash
pip install -r requirements.txt
```

…но это **не обязательно**: работает так: запустил одной строчкой →
компоненты подтягиваются сами) `github.py` при первом запуске сам доустановит
недостающие пакеты (`aiohttp`, `dnspython`, `rich`) через `pip`. Отключить
авто-доустановку: флаг `--no-bootstrap` или `SUBMARINE_NO_BOOTSTRAP=1`.

Требуется Python 3.10+ (используются `X | None`-аннотации).

### Запуск (команда `submarine`)

Как в nuclei (`nuclei -target example.com`), у Submarine — одна команда и цель
через флаг (`submarine -u example.com`). Есть два способа получить её:

**Вариант 1 — установить (рекомендуется, кроссплатформенно).** Создаёт
исполняемую команду `submarine` в `PATH` (Windows: `submarine.exe` в `Scripts`):

```bash
pip install .
submarine -u example.com
```

**Вариант 2 — без установки, через обёртки** (лежат рядом со скриптом; добавьте
папку проекта в `PATH` или вызывайте из неё):

```powershell
.\submarine.cmd -u example.com      # cmd
.\submarine.ps1 -u example.com      # PowerShell
```

```bash
./submarine -u example.com          # Linux/macOS (chmod +x submarine)
```

Само собой, классический способ тоже работает: `python github.py -u example.com`.

## Использование

Весь инструмент — это **один самодостаточный файл** `github.py`. Цель задаётся
флагом `-u`/`--url` или позиционно. Полный прогон (сбор +
takeover-скан) с красивым выводом:

```bash
submarine -u example.com        # или: submarine example.com
```

Полезные флаги:

```bash
submarine -u example.com -o subs.txt --json report.json   # сохранить результаты
submarine -u example.com --sources crtsh,certspotter      # выбрать источники
submarine -u example.com -c 100 -t 3                       # параллельность/таймаут DNS
submarine -u example.com --resolver 1.1.1.1,8.8.8.8        # свои DNS-резолверы
submarine -u example.com --no-takeover                     # только перечислить поддомены
submarine -u example.com --fingerprints my.json            # своя база отпечатков
submarine -u example.com -v                                # лог по каждому источнику
submarine -h                                               # полная документация
```

Код возврата: `1`, если найдены уязвимые/подозрительные хосты, иначе `0`
(удобно для CI/пайплайнов). Полный список кодов — в `submarine -h`.

## Архитектура

Всё собрано в одном скрипте `github.py`; внешняя база отпечатков опциональна.

- **`github.py`** — весь инструмент: bootstrap зависимостей, сбор поддоменов
  (`asyncio`+`aiohttp`), резолв CNAME (`dnspython`), детект takeover, цветной
  вывод (`rich`).
- **`fingerprints.json`** — опциональная внешняя база отпечатков. Если лежит
  рядом со скриптом — подхватывается автоматически и переопределяет встроенную
  базу (`EMBEDDED_FINGERPRINTS`).

Внутри `github.py` логика разбита на те же фазы, что и в исходном ТЗ:
сбор (Шаг 1) → резолв CNAME (Шаг 2) → база отпечатков (Шаг 3) → оркестрация и
вывод (Шаг 4).

### Источники поддоменов

- **crt.sh** — логи Certificate Transparency
- **AlienVault OTX** — passive DNS
- **ThreatCrowd** — passive DNS (API часто недоступен — ошибки гасятся)
- **CertSpotter** (SSLMate) — Certificate Transparency
- **HackerTarget** — hostsearch (бесплатный лимит без ключа)

Все источники опрашиваются **параллельно**; падение одного не ломает остальные.

### Как нормализуются данные

- приведение к нижнему регистру (`.lower()`);
- удаление wildcard-записей (`*.target.com` → `target.com`);
- отсев мусора (email из `common_name`, невалидные hostname, чужие домены);
- дедупликация через `set()`.

### Как детектится takeover

1. Берём CNAME хоста и сопоставляем цель с базой отпечатков.
2. Если сервис захватывается по **NXDOMAIN-логике** (Azure, Elastic Beanstalk) —
   проверяем, что цель CNAME не резолвится.
3. Иначе делаем HTTP(S)-запрос и ищем в теле характерную «страницу-заглушку»
   сервиса (`fingerprint`).

Статусы в выводе:

- **VULNERABLE** — отпечаток подтверждён, сервис реально захватываемый;
- **POTENTIAL** — CNAME на known-сервис, но без явного подтверждения
  (или пограничный сервис) — нужна ручная проверка;
- **NOT_VULNERABLE** — захват не обнаружен.
- 