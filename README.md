<div align="center">

# 🛰️ Submarine

**Пассивный сбор поддоменов (OSINT) + автоматический детект Subdomain Takeover.**
Один самодостаточный файл, запуск одной строкой.

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](#-лицензия)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](#-установка)
[![Single file](https://img.shields.io/badge/single--file-submarine.py-8b5cf6)](submarine.py)
[![Mode](https://img.shields.io/badge/mode-passive%20OSINT-0ea5e9)](#-источники-поддоменов)

</div>

```text
   _____       _                          _
  / ____|     | |                        (_)
 | (___  _   _| |__  _ __ ___   __ _ _ __ _ _ __   ___
  \___ \| | | | '_ \| '_ ` _ \ / _` | '__| | '_ \ / _ \
  ____) | |_| | |_) | | | | | | (_| | |  | | | | |  __/
 |_____/ \__,_|_.__/|_| |_| |_|\__,_|_|  |_|_| |_|\___|
        passive subdomain enum + takeover scan
```

---

## 📑 Содержание

- [🛰️ Submarine](#️-submarine)
  - [📑 Содержание](#-содержание)
  - [🌊 Что это](#-что-это)
  - [✨ Возможности](#-возможности)
  - [📥 Установка](#-установка)
  - [🚀 Запуск (команда `submarine`)](#-запуск-команда-submarine)
  - [🛠 Использование](#-использование)
    - [🚩 Флаги](#-флаги)
    - [🔁 Коды возврата](#-коды-возврата)
  - [🧱 Архитектура](#-архитектура)
    - [🌐 Источники поддоменов](#-источники-поддоменов)
    - [🧹 Как нормализуются данные](#-как-нормализуются-данные)
    - [🎯 Как детектится takeover](#-как-детектится-takeover)
  - [⚠️ Дисклеймер](#️-дисклеймер)
  - [🙏 Благодарности](#-благодарности)
  - [📄 Лицензия](#-лицензия)

---

## 🌊 Что это

**Submarine** — утилита для специалистов по информационной безопасности:

- **пассивно** собирает поддомены цели из открытых источников (OSINT) — без брутфорса и шума;
- автоматически проверяет найденные хосты на **Subdomain Takeover** по базе отпечатков.

> [!NOTE]
> **Вдохновение:** команда [ProjectDiscovery](https://github.com/projectdiscovery).
> База отпечатков опирается на проект [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
> (EdOverflow и контрибьюторы).

## ✨ Возможности

- 🔎 **5 источников** поддоменов, опрашиваются **параллельно** (падение одного не ломает остальные).
- 🧹 **Нормализация** результатов: нижний регистр, отсев wildcard/мусора, дедупликация.
- 🎯 **Детект takeover** по CNAME + NXDOMAIN-логике + HTTP-отпечаткам сервисов.
- 🎨 **Красивый вывод** через [`rich`](https://github.com/Textualize/rich): таблицы, статусы, summary.
- 💾 **Экспорт** результатов в `.txt` и полный отчёт в `.json`.
- 📦 **Один файл** — `submarine.py`. Зависимости при первом запуске подтягиваются сами.
- 🤖 **CI-friendly**: код возврата `1`, если что-то найдено, иначе `0`.

## 📥 Установка

Зависимости можно поставить заранее:

```bash
pip install -r requirements.txt
```

> [!TIP]
> Это **не обязательно**. При первом запуске `submarine.py` сам доустановит недостающие
> пакеты (`aiohttp`, `dnspython`, `rich`) через `pip` — инструмент работает из одной строки.
> Отключить авто-доустановку: флаг `--no-bootstrap` или переменная окружения `SUBMARINE_NO_BOOTSTRAP=1`.
>
> ⚠️ На **Kali / Debian / Ubuntu** авто-доустановка не сработает: системный Python помечен как
> *externally-managed* (PEP 668) и блокирует `pip`. См. блок ниже.

Требуется **Python 3.10+** (используются `X | None`-аннотации).

<details>
<summary><b>🐧 Установка на Kali / Debian / Ubuntu (ошибка <code>externally-managed-environment</code>)</b></summary>

На свежих Debian-дистрибутивах (включая **Kali**) системный Python запрещает ставить пакеты
глобально (PEP 668), поэтому и `pip install .`, и авто-bootstrap падают с
`error: externally-managed-environment`. Это не баг инструмента. Любой из вариантов решает проблему:

```bash
# A — pipx (рекомендуется для CLI: изолирует и кладёт команду `submarine` в PATH)
sudo apt install pipx
pipx install .
submarine -u example.com

# B — virtualenv
python3 -m venv .venv
source .venv/bin/activate
pip install .
submarine -u example.com

# C — зависимости из apt, запуск напрямую (без pip и установки)
sudo apt install python3-aiohttp python3-dnspython python3-rich
python3 submarine.py -u example.com --no-bootstrap
```

> Костыль `pip install . --break-system-packages` тоже сработает, но так можно поломать
> системный Python — лучше venv или pipx.

</details>

## 🚀 Запуск (команда `submarine`)

Как в `nuclei` (`nuclei -target example.com`), у Submarine — одна команда, а цель задаётся
флагом (`submarine -u example.com`). Есть два способа получить эту команду:

<details open>
<summary><b>Вариант 1 — установить (рекомендуется, кроссплатформенно)</b></summary>

Создаёт исполняемую команду `submarine` в `PATH` (на Windows — `submarine.exe` в `Scripts`):

```bash
pip install .
submarine -u example.com
```

</details>

<details>
<summary><b>Вариант 2 — без установки, через обёртки</b></summary>

Обёртки лежат рядом со скриптом. Добавьте папку проекта в `PATH` или вызывайте из неё:

```powershell
.\submarine.cmd -u example.com      # cmd
.\submarine.ps1 -u example.com      # PowerShell
```

```bash
./submarine -u example.com          # Linux/macOS (chmod +x submarine)
```

</details>

Классический способ тоже работает:

```bash
python submarine.py -u example.com
```

## 🛠 Использование

Весь инструмент — это **один самодостаточный файл** `submarine.py`. Цель задаётся флагом
`-u`/`--url` или позиционно. Полный прогон (сбор + takeover-скан) с красивым выводом:

```bash
submarine -u example.com        # или: submarine example.com
```

Полезные комбинации:

```bash
submarine -u example.com -o subs.txt --json report.json   # сохранить результаты
submarine -u example.com --sources crtsh,certspotter      # выбрать источники
submarine -u example.com -c 100 -t 3                       # параллельность / таймаут DNS
submarine -u example.com --resolver 1.1.1.1,8.8.8.8        # свои DNS-резолверы
submarine -u example.com --no-takeover                     # только перечислить поддомены
submarine -u example.com --fingerprints my.json            # своя база отпечатков
submarine -u example.com -v                                # лог по каждому источнику
submarine -h                                               # полная документация
```

<details>
<summary><b>Пример вывода</b></summary>

```text
   _____       _                          _
  / ____|     | |                        (_)
 | (___  _   _| |__  _ __ ___   __ _ _ __ _ _ __   ___
  \___ \| | | | '_ \| '_ ` _ \ / _` | '__| | '_ \ / _ \
  ____) | |_| | |_) | | | | | | (_| | |  | | | | |  __/
 |_____/ \__,_|_.__/|_| |_| |_|\__,_|_|  |_|_| |_|\___|
        passive subdomain enum + takeover scan

Цель: example.com

[+] Найдено уникальных поддоменов: 142
[+] Хостов с CNAME: 37

┏━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓
┃ Хост                    ┃ Статус        ┃ Сервис          ┃
┣━━━━━━━━━━━━━━━━━━━━━━━━━╋━━━━━━━━━━━━━━━╋━━━━━━━━━━━━━━━━━┫
┃ shop.example.com        ┃ VULNERABLE    ┃ GitHub Pages    ┃
┃ legacy.example.com      ┃ POTENTIAL     ┃ Microsoft Azure ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━━━┛

[+] JSON-отчёт сохранён: report.json
```

</details>

### 🚩 Флаги

| Флаг | Назначение | По умолчанию |
| --- | --- | --- |
| `DOMAIN` / `-u`, `-d`, `--url`, `--domain`, `--target` | целевой домен (позиционно или флагом) | — |
| `-s`, `--sources` | источники через запятую | все |
| `-c`, `--concurrency` | параллельность | `50` |
| `-t`, `--timeout` | таймаут DNS-запроса, сек | `5` |
| `--resolver` | свои DNS-сервер(ы) через запятую | системные |
| `-o`, `--output` | сохранить поддомены в текстовый файл | — |
| `--json` | сохранить полный отчёт в JSON | — |
| `--fingerprints` | путь к своей базе отпечатков (JSON) | встроенная |
| `--no-takeover` | только перечислить поддомены | выкл. |
| `--no-bootstrap` | не доустанавливать зависимости | выкл. |
| `-v`, `--verbose` | подробный лог по каждому источнику | выкл. |
| `--version` | версия | — |
| `-h`, `--help` | полная справка | — |

### 🔁 Коды возврата

Удобно для CI/пайплайнов — полный список также в `submarine -h`.

| Код | Значение |
| :-: | --- |
| `0` | чисто — уязвимых/подозрительных поддоменов не найдено |
| `1` | найдены **VULNERABLE** / **POTENTIAL** хосты |
| `2` | ошибка аргументов или источников |
| `3` | не удалось доустановить зависимости |
| `130` | прервано пользователем (Ctrl+C) |

## 🧱 Архитектура

Всё собрано в одном скрипте `submarine.py`; внешняя база отпечатков опциональна.

- **`submarine.py`** — весь инструмент: bootstrap зависимостей, сбор поддоменов
  (`asyncio` + `aiohttp`), резолв CNAME (`dnspython`), детект takeover, цветной вывод (`rich`).
- **`fingerprints.json`** — опциональная внешняя база отпечатков. Если лежит рядом со скриптом —
  подхватывается автоматически и переопределяет встроенную базу (`EMBEDDED_FINGERPRINTS`).

Внутри `submarine.py` логика разбита на те же фазы, что и в исходном ТЗ:

```text
сбор (Шаг 1) → резолв CNAME (Шаг 2) → база отпечатков (Шаг 3) → оркестрация и вывод (Шаг 4)
```

### 🌐 Источники поддоменов

| Источник | Тип данных | Примечание |
| --- | --- | --- |
| **crt.sh** | Certificate Transparency | логи CT |
| **AlienVault OTX** | passive DNS | — |
| **ThreatCrowd** | passive DNS | API часто недоступен — ошибки гасятся |
| **CertSpotter** (SSLMate) | Certificate Transparency | — |
| **HackerTarget** | hostsearch | бесплатный лимит без ключа |

Все источники опрашиваются **параллельно**; падение одного не ломает остальные.

### 🧹 Как нормализуются данные

- приведение к нижнему регистру (`.lower()`);
- удаление wildcard-записей (`*.target.com` → `target.com`);
- отсев мусора (email из `common_name`, невалидные hostname, чужие домены);
- дедупликация через `set()`.

### 🎯 Как детектится takeover

1. Берём CNAME хоста и сопоставляем цель с базой отпечатков.
2. Если сервис захватывается по **NXDOMAIN-логике** (Azure, Elastic Beanstalk) — проверяем,
   что цель CNAME не резолвится.
3. Иначе делаем HTTP(S)-запрос и ищем в теле характерную «страницу-заглушку» сервиса (`fingerprint`).

Статусы в выводе:

| Статус | Что значит |
| --- | --- |
| 🟥 **VULNERABLE** | отпечаток подтверждён, сервис реально захватываемый |
| 🟨 **POTENTIAL** | CNAME на known-сервис, но без явного подтверждения (или пограничный сервис) — нужна ручная проверка! |
| 🟩 **NOT_VULNERABLE** | захват не обнаружен |

## ⚠️ Дисклеймер

> [!CAUTION]
> Автор не несёт ответственности за dual-use продукта. Всё, что происходит с инструментом и
> его пользователем после прочтения этого README и использования инструмента, целиком на стороне
> конечного потребителя.

## 🙏 Благодарности

- [ProjectDiscovery](https://github.com/projectdiscovery) — (идея и UX).
- [EdOverflow / can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) — база отпечатков.
- [Textualize / rich](https://github.com/Textualize/rich) — вывод в терминал.

## 📄 Лицензия

[MIT](LICENSE) © контрибьюторы Submarine.
